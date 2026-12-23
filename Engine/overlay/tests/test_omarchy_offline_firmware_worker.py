# SPDX-License-Identifier: MIT
"""Unit and integration tests for the minimal offline-only firmware worker (Phase 5B)."""

from __future__ import annotations

import ast
import contextlib
import errno
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import plistlib
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
TESTS_DIR = Path(__file__).resolve().parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import omarchy_als  # noqa: E402
import omarchy_isp  # noqa: E402
import omarchy_mesa  # noqa: E402
import omarchy_mt7932  # noqa: E402
import omarchy_mt7932_policy  # noqa: E402
import omarchy_offline_firmware_worker as worker  # noqa: E402
import omarchy_wifi  # noqa: E402
from test_omarchy_mesa import SEAL as MESA_SEAL, TRUST as MESA_TRUST, img4 as mesa_img4, sealed as mesa_sealed  # noqa: E402
from test_omarchy_mt7932 import (  # noqa: E402
    bluetooth_firmware as mt_bt_fw,
    bwc2 as mt_bwc2,
    config as mt_config,
    oca2 as mt_oca2,
    ptx as mt_ptx,
)
from test_omarchy_mt7932_policy import synthetic_pins, synthetic_tables  # noqa: E402


FORBIDDEN_MODULES = frozenset(
    {
        "main",
        "stub",
        "diskutil",
        "system",
        "osenum",
        "osinstall",
        "urlcache",
        "omarchy_asahi",
        "omarchy_runtime",
        "omarchy_planner",
        "omarchy_execution",
        "omarchy_contract",
        "omarchy_stage1",
        "omarchy_image",
        "omarchy_recovery",
        "omarchy_stub_worker",
        "omarchy_apple_aea",
        "omarchy_repair",
        "omarchy_firmware",
        "omarchy_chip",
        "omarchy_macho",
        "subprocess",
        "pty",
        "shutil",
        "urllib",
        "socket",
        "http",
    }
)

ALLOWED_NON_STDLIB_MODULES = frozenset(
    {
        "asahi_firmware",
        "omarchy_als",
        "omarchy_isp",
        "omarchy_mesa",
        "omarchy_mt7932",
        "omarchy_mt7932_policy",
        "omarchy_wifi",
    }
)

CACHED_28_ENGINE = Path.home() / ".cache" / "omarchy-engine" / "0cf1aa87760f90a545298b7cef737c9b497f2cad421d79ac59f557a81f2eb146"


# MARK: - Synthetic Reference `asahi_firmware` Test Doubles (Exact Upstream Contract)


class ReferenceCPIO:
    DIR = 0o040755
    FILE = 0o100644

    def __init__(self, filename):
        self.fd = open(filename, "wb")
        self.closed = False
        self.dirs = set()
        self.inode = 1
        self.nlink = {}
        self.nlinkoff = {}
        self.inodemap = {}

    def cpio_hdr(self, name, mode, size, target=None):
        if target is not None:
            inode = self.inodemap[target]
            self.nlink[inode] += 1
            pos = self.fd.tell()
            for off in self.nlinkoff[inode]:
                self.fd.seek(off)
                self.fd.write(b"%08x" % self.nlink[inode])
            self.fd.seek(pos)
        else:
            inode = self.inode
            self.inode += 1
            self.nlink[inode] = 1
            self.nlinkoff[inode] = []
        self.inodemap[name] = inode
        pos = self.fd.tell()
        if pos & 3:
            self.fd.write(bytes(4 - (pos & 3)))
        self.fd.write(b"070701")
        self.nlinkoff[inode].append(self.fd.tell() + 8 * 4)
        hdr = [inode, mode, 0, 0, self.nlink[inode], 0, size, 0, 0, 0, 0, len(name) + 1, 0]
        self.fd.write(b"".join(b"%08x" % v for v in hdr))
        self.fd.write(name.encode("ascii") + b"\x00")
        pos = self.fd.tell()
        if pos & 3:
            self.fd.write(bytes(4 - (pos & 3)))

    def addfile(self, ti, fd):
        path = ""
        for comp in ti.name.split("/")[:-1]:
            if not comp:
                continue
            path = os.path.join(path, comp)
            if path not in self.dirs:
                self.cpio_hdr(path, self.DIR, 0)
                self.dirs.add(path)
        if ti.type == tarfile.LNKTYPE:
            self.cpio_hdr(ti.name, self.FILE, 0, ti.linkname)
        elif ti.type == tarfile.REGTYPE:
            self.cpio_hdr(ti.name, self.FILE, ti.size)
            self.fd.write(fd.read())
        else:
            raise AssertionError(f"unsupported tar type {ti.type}")

    def close(self):
        if self.closed:
            return
        self.closed = True
        self.cpio_hdr("TRAILER!!!", self.FILE, 0)
        self.fd.close()


class ReferenceFWFile:
    def __init__(self, name, data):
        self.name = name
        self.data = data
        self.sha = hashlib.sha256(data).hexdigest()


class ReferenceFWPackage:
    UBOOT_FILES = {"asmedia/asm2214a-apple.bin"}

    def __init__(self, path):
        self.closed = False
        self.path = path
        self.tarfile = tarfile.open(os.path.join(path, "firmware.tar"), mode="w")
        self.cpiofile = ReferenceCPIO(os.path.join(path, "firmware.cpio"))
        self.hashes = {}
        self.manifest = []

    def add_file(self, name, data):
        ti = tarfile.TarInfo(name)
        fd = None
        if data.sha in self.hashes:
            ti.type = tarfile.LNKTYPE
            ti.linkname = self.hashes[data.sha]
            self.manifest.append(f"LINK {name} {ti.linkname}")
        else:
            ti.type = tarfile.REGTYPE
            ti.size = len(data.data)
            fd = io.BytesIO(data.data)
            self.hashes[data.sha] = name
            self.manifest.append(f"FILE {name} SHA256 {data.sha}")
        self.tarfile.addfile(ti, fd)
        if fd is not None:
            fd.seek(0)
        ti.name = os.path.join("vendorfw", ti.name)
        if ti.linkname:
            ti.linkname = os.path.join("vendorfw", ti.linkname)
        self.cpiofile.addfile(ti, fd)
        if name in self.UBOOT_FILES:
            out_path = os.path.join(self.path, "u-boot", name)
            os.makedirs(os.path.dirname(out_path), exist_ok=True)
            with open(out_path, "wb") as out:
                out.write(data.data)

    def add_files(self, items):
        for name, data in items:
            self.add_file(name, data)

    def close(self):
        if self.closed:
            return
        self.closed = True
        ti = tarfile.TarInfo("vendorfw/.vendorfw.manifest")
        ti.type = tarfile.REGTYPE
        buf = io.BytesIO("".join(line + "\n" for line in self.manifest).encode("ascii"))
        ti.size = len(buf.getvalue())
        self.cpiofile.addfile(ti, buf)
        self.tarfile.close()
        self.cpiofile.close()
        with open(os.path.join(self.path, "manifest.txt"), "w", encoding="utf-8") as fd:
            for line in self.manifest:
                fd.write(line + "\n")


class ReferenceFWNode:
    def __init__(self, this=None, leaves=None):
        self.this = this
        self.leaves = {} if leaves is None else leaves


class ReferenceWiFiBase:
    EXTMAP = {"trx": "bin", "txt": "txt", "clmb": "clm_blob", "txcb": "txcap_blob", "sig": "sig"}
    DIMS = ["C", "s", "P", "M", "V", "m", "A"]

    def __init__(self, source_path):
        self.root = ReferenceFWNode()
        self.load(source_path)

    def process_nvram(self, data):
        return data

    def files(self):
        out = []

        def walk(node, path):
            if node.this is not None:
                ext = path[0]
                chip = path[1].lower()
                step = path[2].lower()
                rest = path[3:]
                board = rest[0].lower() if rest else ""
                suffix = "-" + "-".join(rest[1:]) if len(rest) > 1 else ""
                if board:
                    name = f"brcm/brcmfmac{chip}{step}-pcie.apple,{board}{suffix}.{self.EXTMAP[ext]}"
                else:
                    name = f"brcm/brcmfmac{chip}{step}-pcie.apple.{self.EXTMAP[ext]}"
                out.append((name, node.this))
            for k, child in sorted(node.leaves.items()):
                walk(child, path + [k])

        walk(self.root, [])
        return out


class ReferenceBluetoothFWCollection:
    VENDORMAP = {"AMKOR": "a", "MUR": "m", "USI": "u", "GEN": None}

    def __init__(self, source_path):
        self._files = []
        for fname in sorted(os.listdir(source_path)):
            root, ext = os.path.splitext(fname)
            if ext not in (".bin", ".ptb"):
                continue
            parts = root.split("_")
            if not parts[0].lower().startswith("bcm"):
                continue
            chip_step = parts[0].lower()[3:]
            pcie_idx = parts.index("PCIE")
            board = parts[pcie_idx + 1].lower()
            vendor = next((v for k, v in self.VENDORMAP.items() if k in parts), None)
            base = f"brcm/brcmbt{chip_step}-apple,{board}"
            if vendor:
                base += f"-{vendor}"
            data = (Path(source_path) / fname).read_bytes()
            self._files.append((base + ext, ReferenceFWFile(fname, data)))

    def files(self):
        return self._files


class ReferenceISPBase:
    def __init__(self, source_path):
        self.fwfiles = []
        self.load(source_path)

    def files(self):
        return self.fwfiles


def _make_isp_blob(entry, fill_byte):
    aligned = (entry.size + 63) & ~63
    header = struct.pack(">8I", entry.magic, 1, 0, 0, 0x01000000, 0x00010000, 0, 0x03C00000)
    payload = header + bytes([fill_byte]) * (aligned - len(header))
    rem = len(payload) % omarchy_isp.ALIGNMENT
    if rem:
        payload += b"\x00" * (omarchy_isp.ALIGNMENT - rem)
    return payload


def _make_lsci_blob() -> bytes:
    buf = bytearray(omarchy_als.LSCI_SIZE)
    buf[0:2] = b"\x05\x04"
    struct.pack_into("<H", buf, 4, omarchy_als.LSCI_SIZE)
    struct.pack_into("<5i", buf, 28, 65536, 131072, -32768, 65536, 0)
    for offset in (58, 60, 62, 64, 66, 68):
        struct.pack_into("<H", buf, offset, 255)
    return bytes(buf)


def _make_exbright_plist(lsci: bytes) -> bytes:
    return plistlib.dumps([{"IORegistryEntryName": "exbright", "LSCI": lsci}])


def _make_non_neo_als_plist(cal: bytes) -> bytes:
    return plistlib.dumps(
        [
            {
                "IORegistryEntryName": "als",
                "IORegistryEntryChildren": [
                    {
                        "IORegistryEntryChildren": [
                            {"IORegistryEntryChildren": [{"CalibrationData": cal}]}
                        ]
                    }
                ],
            }
        ]
    )


def _make_wlan_plist(board: str, *, vendor_id: int = 0x14E4) -> bytes:
    return plistlib.dumps(
        [
            {
                "IORegistryEntryName": "wlan",
                "compatible": b"wlan-pcie,bcm4387\x00",
                "vendor-id": struct.pack("<I", vendor_id),
                "module-instance": board.encode("ascii") + b"\x00",
            }
        ]
    )


def _make_arm_io_plist(*, with_spi2: bool) -> bytes:
    children = [{"IORegistryEntryName": "spi3@7510C000"}]
    if with_spi2:
        children.insert(0, {"IORegistryEntryName": "spi2@385108000"})
    return plistlib.dumps([{"IORegistryEntryName": "arm-io", "IORegistryEntryChildren": children}])


def _make_chosen_plist(mac: bytes = b"\x11\x22\x33\x44\x55\x66") -> bytes:
    return plistlib.dumps([{"IORegistryEntryName": "chosen", "mac-address-bluetooth0": mac}])


def _der(tag: int, value: bytes) -> bytes:
    n = len(value)
    if n < 0x80:
        head = bytes([n])
    else:
        size = n.to_bytes((n.bit_length() + 7) // 8, "big")
        head = bytes([0x80 | len(size)]) + size
    return bytes([tag]) + head + value


def _make_im4p(name: str, payload: bytes, desc: str = "synthetic") -> bytes:
    return _der(
        0x30,
        _der(0x16, b"IM4P")
        + _der(0x16, name.encode("ascii"))
        + _der(0x16, desc.encode("ascii"))
        + _der(0x04, payload),
    )


def _extract_im4p(data: bytes) -> tuple[str, bytes]:
    outer_tag, start, end = omarchy_mesa._tlv(data, 0)
    assert outer_tag == 0x30 and end == len(data)
    parts = list(omarchy_mesa._children(data, start, end))
    assert len(parts) == 4
    assert omarchy_mesa._ia5(data, parts[0]) == b"IM4P"
    name = omarchy_mesa._ia5(data, parts[1]).decode("ascii")
    assert parts[3][0] == 0x04
    return name, bytes(data[parts[3][1] : parts[3][2]])


def _make_trackpad_mtfw_im4p(device_key: str) -> bytes:
    xml_body = (
        f"<dict><key>{device_key}</key><array>"
        "<dict><key>Type</key><string>Config</string>"
        "<key>Config</key><dict><key>Interface Config</key><array>"
        "<dict><key>bInterfaceNumber</key><integer>0</integer></dict>"
        "</array></dict></dict></array></dict>"
    ).encode("ascii")
    return _make_im4p("mtfw", xml_body)


def _make_reference_firmware_modules() -> worker.FirmwareModules:
    isp_setfiles = (
        omarchy_isp.SetFile(0x558, 0x19210106, "1921_01XX", 0xAD40),
        omarchy_isp.SetFile(0x558, 0x19220201, "1922_02XX", 0xAD40),
    )

    mt_mod = SimpleNamespace(
        DEVICE_KIND_TRACKPAD="trackpad",
        DEVICE_KIND_TOUCHBAR="touchbar",
        DEVICE_KIND_UNKNOWN="unknown",
    )

    def device_key_to_kind(key):
        if key.startswith("C1FD"):
            return mt_mod.DEVICE_KIND_TRACKPAD
        if key.startswith("C1FB"):
            return mt_mod.DEVICE_KIND_TOUCHBAR
        return mt_mod.DEVICE_KIND_UNKNOWN

    mt_mod.device_key_to_kind = device_key_to_kind

    class ReferenceMultitouchFWCollection:
        def __init__(self, source_path):
            self.fwfiles = []
            root = Path(source_path)
            if not root.exists():
                return
            for machine_dir in sorted(root.iterdir()):
                if not machine_dir.name.startswith("j") or not machine_dir.is_dir():
                    continue
                mtfw = machine_dir / "Multitouch.im4p"
                if not mtfw.is_file():
                    continue
                im4p_name, xml_bytes = _extract_im4p(mtfw.read_bytes())
                assert im4p_name == "mtfw"
                wrapped = b"<plist version=\"1.0\">" + xml_bytes.rstrip(b"\x00") + b"</plist>"
                plist = plistlib.loads(wrapped)
                for key in sorted(plist):
                    kind = mt_mod.device_key_to_kind(key)
                    if kind == mt_mod.DEVICE_KIND_TRACKPAD:
                        name = f"apple/tpmtfw-{machine_dir.name}.bin"
                        payload = b"HIDF" + key.encode("ascii") + machine_dir.name.encode("ascii")
                        self.fwfiles.append((name, ReferenceFWFile(name, payload)))

        def files(self):
            return self.fwfiles

    mt_mod.MultitouchFWCollection = ReferenceMultitouchFWCollection

    class ReferenceKernelFWCollection:
        def __init__(self, source_path):
            self.fwfiles = []
            im4p_name, raw = _extract_im4p(Path(source_path).read_bytes())
            assert im4p_name == "krnl"
            off = raw.index(b"2214A_RCFG")
            size = struct.unpack("<I", raw[off + 0x2F : off + 0x33])[0]
            if size != 0x18000:
                raise ValueError(f"Unexpected ASMedia firmware size {size:#x}")
            blob = raw[off + 0x33 : off + 0x33 + size]
            self.fwfiles.append(("asmedia/asm2214a-apple.bin", ReferenceFWFile("asmedia/asm2214a-apple.bin", blob)))

        def files(self):
            return self.fwfiles

    return worker.FirmwareModules(
        core=SimpleNamespace(FWFile=ReferenceFWFile, FWPackage=ReferenceFWPackage),
        cpio=SimpleNamespace(CPIO=ReferenceCPIO),
        bluetooth=SimpleNamespace(BluetoothFWCollection=ReferenceBluetoothFWCollection),
        wifi=SimpleNamespace(FWFile=ReferenceFWFile, FWNode=ReferenceFWNode, WiFiFWCollection=ReferenceWiFiBase),
        isp=SimpleNamespace(FWFile=ReferenceFWFile, ISP_SETFILES=isp_setfiles, ISPFWCollection=ReferenceISPBase),
        multitouch=mt_mod,
        kernel=SimpleNamespace(KernelFWCollection=ReferenceKernelFWCollection),
        asmedia=SimpleNamespace(),
    )


def _make_synthetic_kernelcache(asmedia_payload: bytes | None = None) -> bytes:
    payload = asmedia_payload if asmedia_payload is not None else (b"\xAB" * 0x18000)
    raw = b"KERNEL_PREFIX" + b"2214A_RCFG" + b"\x00" * (0x2F - 10) + struct.pack("<I", len(payload)) + payload
    return _make_im4p("krnl", raw)


def _write_bundle_file(bundle_dir: Path, rel_path: str, data: bytes, category: str) -> dict[str, object]:
    dest = bundle_dir / rel_path
    dest.parent.mkdir(parents=True, exist_ok=True)
    # Enforce 0700 on all intermediate dirs within bundle_dir.
    cur = bundle_dir
    for part in Path(rel_path).parts[:-1]:
        cur = cur / part
        os.chmod(cur, 0o700)
    dest.write_bytes(data)
    os.chmod(dest, 0o600)
    return {
        "relative_path": rel_path,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "category": category,
    }


def _write_manifest(bundle_dir: Path, manifest: dict[str, object]) -> None:
    path = bundle_dir / worker.MANIFEST_FILENAME
    path.write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    os.chmod(path, 0o600)


def _base_manifest(
    *,
    device_class: str = "j314sap",
    device_identifier: str = "apple,j314s",
    chip_id: str = "0x6000",
    required_peripherals: list[str] | None = None,
    optional_peripherals: list[str] | None = None,
) -> dict[str, object]:
    return {
        "schema_version": 1,
        "host": {
            "device_class": device_class,
            "device_identifier": device_identifier,
            "chip_id": chip_id,
            "macos_version": "26.6.2",
            "sfr_version": "26.6.83.0.0,0",
            "required_peripherals": [] if required_peripherals is None else required_peripherals,
            "optional_peripherals": [] if optional_peripherals is None else optional_peripherals,
        },
        "isc_factory": {
            "hmca_records": [],
        },
        "ioreg_snapshots": {},
        "recovery_inputs": {
            "wifi_files": [],
            "bluetooth_files": [],
            "camera_daemons": [],
            "multitouch_files": [],
            "kernel_files": [],
            "als_files": [],
            "asmedia_files": [],
        },
        "ipsw_inputs": {
            "fud_firmware_files": [],
            "pinned_radio_25g83_files": [],
        },
        "installed_system_wifi": {
            "source_volume_read_only": False,
            "files": [],
        },
    }


def _imported_top_level_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                found.add(node.module.split(".", 1)[0])
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id == "__import__":
                raise AssertionError(f"dynamic __import__ forbidden in {path.name}")
            if isinstance(node.func, ast.Attribute) and node.func.attr in {
                "import_module",
                "system",
                "popen",
                "spawnl",
                "spawnv",
                "spawnlp",
                "spawnvp",
                "execv",
                "execl",
                "execve",
                "posix_spawn",
                "posix_spawnp",
                "fork",
                "forkpty",
            }:
                raise AssertionError(f"forbidden call .{node.func.attr} in {path.name}")
    return found


class ImportIsolationAndSubprocessBanTests(unittest.TestCase):
    def test_ast_zero_forbidden_imports_and_no_subprocess_or_dynamic_imports(self):
        worker_path = SRC_DIR / "omarchy_offline_firmware_worker.py"
        imported = _imported_top_level_modules(worker_path)
        self.assertEqual(imported & FORBIDDEN_MODULES, set())
        stdlib = set(sys.stdlib_module_names)
        non_stdlib = imported - stdlib
        self.assertTrue(
            non_stdlib.issubset(ALLOWED_NON_STDLIB_MODULES),
            f"unexpected non-stdlib imports: {sorted(non_stdlib - ALLOWED_NON_STDLIB_MODULES)}",
        )
        # Ensure asahi_firmware.als (which invokes ioreg via subprocess) is never referenced.
        source_text = worker_path.read_text(encoding="utf-8")
        self.assertNotIn("import asahi_firmware.als", source_text)
        self.assertNotIn("from asahi_firmware import als", source_text)

    def test_fresh_interpreter_import_loads_no_forbidden_control_plane_modules(self):
        # Unmodified existing `omarchy_{als,wifi,mesa,mt7932}.py` carry inert top-level
        # stdlib imports (`subprocess`/`shutil`); Phase 5B forbids editing them, and
        # `_install_offline_audit_hook()` blocks all runtime subprocess/network/device calls.
        forbidden = sorted(FORBIDDEN_MODULES - {"subprocess", "shutil", "urllib", "socket", "http", "pty"})
        code = (
            "import json, sys; import omarchy_offline_firmware_worker; "
            f"forbidden = {forbidden!r}; "
            "print(json.dumps([m for m in forbidden if m in sys.modules]))"
        )
        env = {"PATH": "/usr/bin:/bin", "PYTHONPATH": str(SRC_DIR), "PYTHONDONTWRITEBYTECODE": "1"}
        proc = subprocess.run(
            [sys.executable, "-B", "-s", "-c", code],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(json.loads(proc.stdout), [])

    def test_runtime_audit_hook_blocks_subprocess_network_and_dev_access(self):
        code = """
import os, socket, subprocess, sys
import omarchy_offline_firmware_worker as w
w._install_offline_audit_hook()
checks = [
    ("subprocess.Popen", lambda: subprocess.Popen(["/bin/true"])),
    ("os.system", lambda: os.system("true")),
    ("os.posix_spawn", lambda: os.posix_spawn("/bin/true", ["/bin/true"], {})),
    ("socket.connect", lambda: socket.socket().connect(("127.0.0.1", 1))),
    ("socket.bind", lambda: socket.socket().bind(("127.0.0.1", 0))),
    ("open_dev", lambda: open("/dev/rdisk0", "rb")),
    ("os_open_dev", lambda: os.open("/dev/disk0", os.O_RDONLY)),
]
for label, fn in checks:
    try:
        fn()
    except PermissionError:
        continue
    raise SystemExit(f"audit hook failed to block {label}")
"""
        env = {"PATH": "/usr/bin:/bin", "PYTHONPATH": str(SRC_DIR), "PYTHONDONTWRITEBYTECODE": "1"}
        proc = subprocess.run(
            [sys.executable, "-B", "-s", "-c", code],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)


class BundleValidationSecurityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        os.chmod(self.root, 0o700)
        self.bundle = self.root / "bundle"
        self.output = self.root / "output"
        self.result_dir = self.root / "result"
        for d in (self.bundle, self.output, self.result_dir):
            d.mkdir(mode=0o700)
            os.chmod(d, 0o700)
        self.result_file = self.result_dir / "result.json"

    def _populate_minimal_valid_bundle(self):
        m = _base_manifest()
        m["ioreg_snapshots"]["wlan_plist"] = _write_bundle_file(
            self.bundle, "ioreg_snapshots/wlan.plist", plistlib.dumps([]), "ioreg_snapshot"
        )
        m["recovery_inputs"]["bluetooth_files"].append(
            _write_bundle_file(
                self.bundle,
                "recovery_inputs/bluetooth/bcm4387c2_PCIE_tokara_USI.bin",
                b"bt-bin",
                "recovery_input",
            )
        )
        _write_manifest(self.bundle, m)
        return m

    def test_rejects_symlink_inside_bundle(self):
        self._populate_minimal_valid_bundle()
        (self.bundle / "recovery_inputs" / "evil-link").symlink_to("/etc/hosts")
        with self.assertRaisesRegex(worker.InvalidBundleError, "symbolic link"):
            worker.load_and_verify_bundle(self.bundle)

    def test_rejects_unlisted_file_and_empty_unlisted_dir(self):
        self._populate_minimal_valid_bundle()
        extra = self.bundle / "recovery_inputs" / "extra.bin"
        extra.write_bytes(b"extra")
        os.chmod(extra, 0o600)
        with self.assertRaisesRegex(worker.InvalidBundleError, "unlisted file"):
            worker.load_and_verify_bundle(self.bundle)
        extra.unlink()

        empty_dir = self.bundle / "empty_dir"
        empty_dir.mkdir(mode=0o700)
        os.chmod(empty_dir, 0o700)
        with self.assertRaisesRegex(worker.InvalidBundleError, "empty unlisted"):
            worker.load_and_verify_bundle(self.bundle)

    def test_rejects_non_0700_dir_non_0600_file_and_hardlinked_file(self):
        self._populate_minimal_valid_bundle()
        os.chmod(self.bundle, 0o755)
        self.addCleanup(lambda: os.chmod(self.bundle, 0o700))
        with self.assertRaisesRegex(worker.InvalidBundleError, "0700"):
            worker.load_and_verify_bundle(self.bundle)
        os.chmod(self.bundle, 0o700)

        bt = self.bundle / "recovery_inputs/bluetooth/bcm4387c2_PCIE_tokara_USI.bin"
        os.chmod(bt, 0o644)
        with self.assertRaisesRegex(worker.InvalidBundleError, "0600"):
            worker.load_and_verify_bundle(self.bundle)
        os.chmod(bt, 0o600)

        outside_link = self.root / "outside-hardlink.bin"
        os.link(bt, outside_link)
        with self.assertRaisesRegex(worker.InvalidBundleError, "hardlinked"):
            worker.load_and_verify_bundle(self.bundle)

    def test_rejects_sha256_mismatch_duplicate_json_keys_and_forbidden_root_keys(self):
        self._populate_minimal_valid_bundle()
        bt = self.bundle / "recovery_inputs/bluetooth/bcm4387c2_PCIE_tokara_USI.bin"
        bt.write_bytes(b"BT-TAM")
        os.chmod(bt, 0o600)
        with self.assertRaisesRegex(worker.InvalidBundleError, "SHA-256"):
            worker.load_and_verify_bundle(self.bundle)

        # Duplicate JSON key
        dup_json = '{"schema_version": 1, "schema_version": 1}'
        (self.bundle / worker.MANIFEST_FILENAME).write_text(dup_json, encoding="utf-8")
        os.chmod(self.bundle / worker.MANIFEST_FILENAME, 0o600)
        with self.assertRaisesRegex(worker.InvalidBundleError, "duplicate JSON key"):
            worker.load_and_verify_bundle(self.bundle)

        # Forbidden MSRk / root_key file in bundle
        self._populate_minimal_valid_bundle()
        msrk = self.bundle / "isc_factory" / "MSRk-0000"
        msrk.parent.mkdir(mode=0o700, exist_ok=True)
        os.chmod(msrk.parent, 0o700)
        msrk.write_bytes(b"secret")
        os.chmod(msrk, 0o600)
        with self.assertRaisesRegex(worker.InvalidBundleError, "forbidden device-private key"):
            worker.load_and_verify_bundle(self.bundle)

    def test_rejects_non_readonly_system_wifi_and_overlapping_cli_paths(self):
        m = _base_manifest()
        m["installed_system_wifi"] = {
            "source_volume_read_only": False,
            "files": [
                _write_bundle_file(
                    self.bundle,
                    "installed_system_wifi/C-4388__s-C2/aruba.trx",
                    b"wifi",
                    "installed_system_wifi",
                )
            ],
        }
        _write_manifest(self.bundle, m)
        with self.assertRaisesRegex(worker.InvalidBundleError, "read-only"):
            worker.load_and_verify_bundle(self.bundle)

        # Overlapping --bundle and --result must not touch --result.
        rc = worker.main(
            ["--bundle", str(self.bundle), "--output", str(self.output), "--result", str(self.bundle / "x.json")],
            firmware_modules=_make_reference_firmware_modules(),
            install_audit_hook=False,
        )
        self.assertEqual(rc, 2)
        self.assertFalse((self.bundle / "x.json").exists())

        # APFS case-alias overlap detection (B2)
        self.assertTrue(worker._paths_overlap(self.root / "Bundle", self.root / "bundle"))
        self.assertTrue(worker._paths_overlap(self.root / "Output" / "sub", self.root / "output"))
        rc_case = worker.main(
            [
                "--bundle",
                str(self.bundle),
                "--output",
                str(self.output),
                "--result",
                str(self.output.parent / "OUTPUT" / "r.json"),
            ],
            firmware_modules=_make_reference_firmware_modules(),
            install_audit_hook=False,
        )
        self.assertEqual(rc_case, 2)
        self.assertEqual(os.listdir(self.output), [])

    def test_rejects_raw_isc_partition_dump_msrk_explicit_null_and_unpinned_25g83(self):
        # 1. Explicit JSON null on optional manifest field rejected (N2).
        m_null = _base_manifest()
        m_null["ioreg_snapshots"]["chosen_plist"] = None
        with self.assertRaisesRegex(worker.InvalidBundleError, "omitted rather than null"):
            worker.parse_manifest_json(m_null)

        # 2. Legacy raw isc_partition_image key rejected (B1).
        m_legacy = _base_manifest()
        m_legacy["isc_factory"]["isc_partition_image"] = _write_bundle_file(
            self.bundle, "isc_factory/isc_partition.img", b"RAW", "isc_factory"
        )
        with self.assertRaisesRegex(worker.InvalidBundleError, "invalid isc_factory"):
            worker.parse_manifest_json(m_legacy)
        (self.bundle / "isc_factory/isc_partition.img").unlink()

        # 3. Raw whole-partition dump stuffed into mesa_calibration.der rejected (B1).
        m_raw = _base_manifest(device_class="j700ap", device_identifier="apple,j700", chip_id="0x8140")
        m_raw["isc_factory"]["mesa_calibration_record"] = _write_bundle_file(
            self.bundle,
            "isc_factory/mesa_calibration.der",
            b"\x00" * 128 + mesa_img4() + b"\x00" * 128,
            "isc_factory",
        )
        _write_manifest(self.bundle, m_raw)
        with self.assertRaisesRegex(worker.InvalidBundleError, "single carved"):
            worker.load_and_verify_bundle(self.bundle)

        # 4. MSRk root-key DER stuffed into mesa_calibration.der rejected (B1).
        msrk_im4p = _make_im4p("MSRk", b"CALB" + b"\x55" * 100)
        msrk_img4 = _der(0x30, _der(0x16, b"IMG4") + msrk_im4p + _der(0xA0, _der(0x30, _der(0x16, b"IM4M"))))
        m_raw["isc_factory"]["mesa_calibration_record"] = _write_bundle_file(
            self.bundle,
            "isc_factory/mesa_calibration.der",
            msrk_img4,
            "isc_factory",
        )
        _write_manifest(self.bundle, m_raw)
        with self.assertRaisesRegex(worker.InvalidBundleError, "invalid mesa_calibration_record"):
            worker.load_and_verify_bundle(self.bundle)
        (self.bundle / "isc_factory/mesa_calibration.der").unlink()
        (self.bundle / "isc_factory").rmdir()

        # 5. Unpinned / fake Apple 25G83 radio file rejected by default (B4).
        m_radio = _base_manifest(device_class="j700ap", device_identifier="apple,j700", chip_id="0x8140")
        m_radio["ipsw_inputs"]["pinned_radio_25g83_files"] = [
            _write_bundle_file(
                self.bundle,
                f"ipsw_inputs/radio_25g83/sunrise/{omarchy_mt7932.WIFI_RAM}",
                b"FAKE_RADIO_PAYLOAD",
                "ipsw_input",
            )
        ]
        _write_manifest(self.bundle, m_radio)
        with self.assertRaisesRegex(worker.InvalidBundleError, "unpinned or digest-mismatched"):
            worker.load_and_verify_bundle(self.bundle)


class BoardFamilyAndPeripheralRulesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        os.chmod(self.root, 0o700)
        self.fw = _make_reference_firmware_modules()

    def _new_dirs(self, label: str) -> tuple[Path, Path, Path]:
        base = self.root / label
        base.mkdir(mode=0o700)
        os.chmod(base, 0o700)
        bundle = base / "bundle"
        output = base / "output"
        result_dir = base / "result"
        for d in (bundle, output, result_dir):
            d.mkdir(mode=0o700)
            os.chmod(d, 0o700)
        return bundle, output, result_dir / "result.json"

    def _run_with_subprocess_banned(
        self,
        bundle: Path,
        output: Path,
        result_file: Path,
        *,
        pinned_25g83_pins: dict[str, tuple[int, str]] | None = None,
    ) -> tuple[int, dict]:
        def forbid(*_a, **_kw):
            raise AssertionError("subprocess is strictly forbidden in offline firmware worker")

        stack = [
            mock.patch("subprocess.run", side_effect=forbid),
            mock.patch("subprocess.Popen", side_effect=forbid),
        ]
        if pinned_25g83_pins is not None:
            stack.append(mock.patch.dict(worker.AUTHORITATIVE_25G83_RADIO_PINS, pinned_25g83_pins, clear=True))
        with contextlib.ExitStack() as es:
            for ctx in stack:
                es.enter_context(ctx)
            rc = worker.main(
                ["--bundle", str(bundle), "--output", str(output), "--result", str(result_file)],
                firmware_modules=self.fw,
                install_audit_hook=False,
            )
        payload = json.loads(result_file.read_text(encoding="utf-8"))
        return rc, payload

    def test_m1_pro_full_offline_collection_hardlinks_cpio_asmedia_als(self):
        bundle, output, result_file = self._new_dirs("m1pro")
        m = _base_manifest(
            device_class="j314sap",
            device_identifier="apple,j314s",
            chip_id="0x6000",
            required_peripherals=["wifi", "bluetooth", "camera", "multitouch", "asmedia", "als"],
        )
        shared_wifi_blob = b"SHARED_WIFI_FIRMWARE_BYTES_FOR_HARDLINK_DEDUP"
        m["recovery_inputs"]["wifi_files"] = [
            _write_bundle_file(bundle, "recovery_inputs/wifi/C-4387__s-C2/P-j314s_M-SPPR.txt", b"nvram=1\n", "recovery_input"),
            _write_bundle_file(bundle, "recovery_inputs/wifi/C-4387__s-C2/j314s.trx", shared_wifi_blob, "recovery_input"),
            _write_bundle_file(bundle, "recovery_inputs/wifi/C-4387__s-C2/j314s.clmb", shared_wifi_blob, "recovery_input"),
        ]
        m["recovery_inputs"]["bluetooth_files"] = [
            _write_bundle_file(bundle, "recovery_inputs/bluetooth/bcm4387c2_PCIE_j314s_USI.bin", b"bt-bin", "recovery_input"),
            _write_bundle_file(bundle, "recovery_inputs/bluetooth/bcm4387c2_PCIE_j314s_USI.ptb", b"bt-ptb", "recovery_input"),
        ]
        m["recovery_inputs"]["camera_daemons"] = [
            _write_bundle_file(
                bundle,
                "recovery_inputs/usr/sbin/appleh13camerad",
                _make_isp_blob(omarchy_isp.SetFile(0x558, 0x19210106, "1921_01XX", 0xAD40), 0x41),
                "recovery_input",
            )
        ]
        m["ipsw_inputs"]["fud_firmware_files"] = [
            _write_bundle_file(
                bundle,
                "ipsw_inputs/fud_firmware/j314s/Multitouch.im4p",
                _make_trackpad_mtfw_im4p("C1FD0,0"),
                "ipsw_input",
            )
        ]
        m["ipsw_inputs"]["kernelcache"] = _write_bundle_file(
            bundle, "ipsw_inputs/kernelcache/kernelcache.release.mac13g", _make_synthetic_kernelcache(), "ipsw_input"
        )
        m["ioreg_snapshots"]["wlan_plist"] = _write_bundle_file(
            bundle, "ioreg_snapshots/wlan.plist", _make_wlan_plist("j314s"), "ioreg_snapshot"
        )
        m["ioreg_snapshots"]["als_plist"] = _write_bundle_file(
            bundle, "ioreg_snapshots/als.plist", _make_non_neo_als_plist(b"ALS_CAL_DATA"), "ioreg_snapshot"
        )
        m["isc_factory"]["hmca_records"] = [
            _write_bundle_file(bundle, "isc_factory/hmca/HmCA0001", b"RAW_HMCA_DATA", "isc_factory")
        ]
        _write_manifest(bundle, m)

        rc, payload = self._run_with_subprocess_banned(bundle, output, result_file)
        self.assertEqual(rc, 0, payload)
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["optional_asmedia_present"])

        manifest_text = (output / "vendorfw" / "manifest.txt").read_text(encoding="utf-8")
        # Duplicate shared_wifi_blob produces a LINK entry (TAR hardlink + CPIO nlink=2).
        self.assertIn("LINK ", manifest_text)
        self.assertIn("asmedia/asm2214a-apple.bin", manifest_text)
        self.assertIn("apple/aop-als-cal.bin", manifest_text)
        self.assertIn("apple/HmCA0001", manifest_text)
        self.assertTrue((output / "vendorfw/u-boot/asmedia/asm2214a-apple.bin").is_file())

        # Verify fallback archive contains zero symlinks and zero MSRk entries.
        with tarfile.open(output / "asahi/all_firmware.tar.gz", mode="r:gz") as tf:
            names = {member.name for member in tf.getmembers()}
            for member in tf.getmembers():
                self.assertFalse(member.issym())
            self.assertIn("appleh13camerad", names)
            self.assertIn("apple/HmCA0001", names)

    def test_m4_j715_decoupled_h16_libexec_and_installed_system_c2_wifi(self):
        bundle, output, result_file = self._new_dirs("j715")
        m = _base_manifest(
            device_class="j715ap",
            device_identifier="apple,j715",
            chip_id="0x8132",
            required_peripherals=["wifi", "bluetooth", "camera"],
        )
        # Recovery has dangling/empty Wi-Fi for aruba, while installed read-only system has full C2 set.
        m["recovery_inputs"]["bluetooth_files"] = [
            _write_bundle_file(bundle, "recovery_inputs/bluetooth/bcm4388c2_PCIE_aruba_USI.bin", b"bt-bin", "recovery_input"),
            _write_bundle_file(bundle, "recovery_inputs/bluetooth/bcm4388c2_PCIE_aruba_USI.ptb", b"bt-ptb", "recovery_input"),
        ]
        m["recovery_inputs"]["camera_daemons"] = [
            _write_bundle_file(
                bundle,
                "recovery_inputs/usr/libexec/appleh16camerad",
                _make_isp_blob(omarchy_isp.IMX958_2224, 0x24) + _make_isp_blob(omarchy_isp.IMX958_2226, 0x26),
                "recovery_input",
            )
        ]
        m["ioreg_snapshots"]["wlan_plist"] = _write_bundle_file(
            bundle, "ioreg_snapshots/wlan.plist", _make_wlan_plist("aruba"), "ioreg_snapshot"
        )
        m["installed_system_wifi"] = {
            "source_volume_read_only": True,
            "files": [
                _write_bundle_file(bundle, "installed_system_wifi/C-4388__s-C2/aruba.trx", b"c2-bin", "installed_system_wifi"),
                _write_bundle_file(bundle, "installed_system_wifi/C-4388__s-C2/aruba.clmb", b"c2-clmb", "installed_system_wifi"),
                _write_bundle_file(bundle, "installed_system_wifi/C-4388__s-C2/P-aruba_M-SPPR.txt", b"nvram=c2\n", "installed_system_wifi"),
            ],
        }
        _write_manifest(bundle, m)

        rc, payload = self._run_with_subprocess_banned(bundle, output, result_file)
        self.assertEqual(rc, 0, payload)
        manifest_text = (output / "vendorfw" / "manifest.txt").read_text(encoding="utf-8")
        self.assertIn("apple/isp_2224_01XX.dat", manifest_text)
        self.assertIn("apple/isp_2226_02XX.dat", manifest_text)
        self.assertIn("brcm/brcmfmac4388c2-pcie.apple,aruba.bin", manifest_text)
        with tarfile.open(output / "asahi/all_firmware.tar.gz", mode="r:gz") as tf:
            names = {member.name for member in tf.getmembers()}
            self.assertIn("appleh16camerad", names)
            self.assertIn("firmware/wifi/C-4388__s-C2/aruba.trx", names)

    def _populate_neo_bundle(
        self,
        bundle: Path,
        *,
        required_peripherals: list[str],
        optional_peripherals: list[str],
        include_radio: bool = True,
        break_policy: bool = False,
        include_spi2: bool = True,
        include_isc: bool = True,
    ) -> dict[str, tuple[int, str]]:
        m = _base_manifest(
            device_class="j700ap",
            device_identifier="apple,j700",
            chip_id="0x8140",
            required_peripherals=required_peripherals,
            optional_peripherals=optional_peripherals,
        )
        m["ipsw_inputs"]["fud_firmware_files"] = [
            _write_bundle_file(
                bundle,
                "ipsw_inputs/fud_firmware/j700/Multitouch.im4p",
                _make_trackpad_mtfw_im4p("C1FE0,0"),
                "ipsw_input",
            )
        ]
        m["recovery_inputs"]["camera_daemons"] = [
            _write_bundle_file(
                bundle,
                "recovery_inputs/usr/libexec/appleh16camerad",
                _make_isp_blob(omarchy_isp.SetFile(0x558, 0x19210106, "1921_01XX", 0xAD40), 0x21)
                + _make_isp_blob(omarchy_isp.SetFile(0x558, 0x19220201, "1922_02XX", 0xAD40), 0x22)
                + _make_isp_blob(omarchy_isp.IMX558_1925, 0x25),
                "recovery_input",
            )
        ]
        m["ioreg_snapshots"]["exbright_lsci_plist"] = _write_bundle_file(
            bundle, "ioreg_snapshots/exbright_lsci.plist", _make_exbright_plist(_make_lsci_blob()), "ioreg_snapshot"
        )
        m["ioreg_snapshots"]["arm_io_spi2_plist"] = _write_bundle_file(
            bundle, "ioreg_snapshots/arm_io_spi2.plist", _make_arm_io_plist(with_spi2=include_spi2), "ioreg_snapshot"
        )
        if include_isc:
            m["isc_factory"]["mesa_calibration_record"] = _write_bundle_file(
                bundle, "isc_factory/mesa_calibration.der", mesa_img4(), "isc_factory"
            )
            m["isc_factory"]["seal_record"] = _write_bundle_file(
                bundle, "isc_factory/factory/seal-0000", MESA_SEAL, "isc_factory"
            )
            trust_hex = hashlib.sha256(MESA_TRUST).hexdigest()
            m["isc_factory"]["trust_object"] = _write_bundle_file(
                bundle, f"isc_factory/factory/trustobject-{trust_hex}", MESA_TRUST, "isc_factory"
            )
            m["isc_factory"]["trust_object_current"] = _write_bundle_file(
                bundle, "isc_factory/factory/trustobject-current", MESA_TRUST, "isc_factory"
            )
        synthetic_radio_pins: dict[str, tuple[int, str]] = {}
        if include_radio:
            m["ioreg_snapshots"]["chosen_plist"] = _write_bundle_file(
                bundle, "ioreg_snapshots/chosen.plist", _make_chosen_plist(), "ioreg_snapshot"
            )
            bwc2_blob = mt_bwc2({b"OCA2": mt_oca2(), b"WCAL": b"BLOB" + b"w" * 100, b"BCAL": b"BLOB" + b"b" * 100})
            m["ioreg_snapshots"]["bwc2_record"] = _write_bundle_file(
                bundle, "ioreg_snapshots/BWC2-0000", bwc2_blob, "ioreg_snapshot"
            )
            radio_files = [
                _write_bundle_file(bundle, f"ipsw_inputs/radio_25g83/sunrise/{omarchy_mt7932.WIFI_PATCH}", b"patch", "ipsw_input"),
                _write_bundle_file(bundle, f"ipsw_inputs/radio_25g83/sunrise/{omarchy_mt7932.WIFI_RAM}", b"ram", "ipsw_input"),
                _write_bundle_file(bundle, "ipsw_inputs/radio_25g83/sunrise/IZUBA_PPR_MT7932.bin", b"BLOB" + b"p" * 408, "ipsw_input"),
                _write_bundle_file(bundle, "ipsw_inputs/radio_25g83/sunrise/IZUBA_wifi.cfg", mt_config().encode("ascii"), "ipsw_input"),
                _write_bundle_file(bundle, f"ipsw_inputs/radio_25g83/bluetooth/{omarchy_mt7932.BT_FIRMWARE[0]}", mt_bt_fw(), "ipsw_input"),
                _write_bundle_file(bundle, f"ipsw_inputs/radio_25g83/bluetooth/{omarchy_mt7932.BT_FIRMWARE[1]}", mt_bt_fw(), "ipsw_input"),
                _write_bundle_file(bundle, f"ipsw_inputs/radio_25g83/bluetooth/{omarchy_mt7932.BT_PTX}", mt_ptx(), "ipsw_input"),
            ]
            tables = synthetic_tables()
            for tname, tdata in sorted(tables.items()):
                blob = b"BROKEN" if (break_policy and tname == omarchy_mt7932_policy.POWER_NAME) else tdata
                radio_files.append(
                    _write_bundle_file(bundle, f"ipsw_inputs/radio_25g83/sunrise/{tname}", blob, "ipsw_input")
                )
            for rf in radio_files:
                sub = str(rf["relative_path"])[len("ipsw_inputs/radio_25g83/") :]
                synthetic_radio_pins[sub] = (int(rf["size_bytes"]), str(rf["sha256"]))
            m["ipsw_inputs"]["pinned_radio_25g83_files"] = radio_files
        _write_manifest(bundle, m)
        return synthetic_radio_pins

    def _patch_synthetic_policy_pins(self):
        original_derive = omarchy_mt7932_policy.derive
        expected_inv = omarchy_mt7932_policy.inventory_digest(
            original_derive(synthetic_tables(), pins=None, input_pins=None)
        )

        def derive(tables, *args, **kwargs):
            kwargs.setdefault("inventory_pin", expected_inv)
            return original_derive(tables, *args, **kwargs)

        stack = [
            mock.patch.object(omarchy_mt7932_policy, "derive", derive),
            mock.patch.dict(omarchy_mt7932_policy.PINNED_OUTPUT, synthetic_pins(), clear=True),
            mock.patch.dict(
                omarchy_mt7932_policy.PINNED_INPUT,
                {n: hashlib.sha256(d).hexdigest() for n, d in synthetic_tables().items()},
                clear=True,
            ),
        ]
        for p in stack:
            p.start()
            self.addCleanup(p.stop)

    def test_neo_full_offline_parse_and_zero_root_key_collection(self):
        self._patch_synthetic_policy_pins()
        bundle, output, result_file = self._new_dirs("neo-full")
        radio_pins = self._populate_neo_bundle(
            bundle, required_peripherals=["radio", "touch-id"], optional_peripherals=[]
        )

        rc, payload = self._run_with_subprocess_banned(
            bundle, output, result_file, pinned_25g83_pins=radio_pins
        )
        self.assertEqual(rc, 0, payload)
        self.assertTrue(payload["ok"])
        manifest_text = (output / "vendorfw/manifest.txt").read_text(encoding="utf-8")
        self.assertIn("apple/tpmtfw-j700.bin", manifest_text)
        self.assertIn("apple/j700-aop-als-cal.bin", manifest_text)
        self.assertIn("apple/isp_1925_03XX.dat", manifest_text)
        self.assertIn("apple/mesacal-j700.bin", manifest_text)
        self.assertIn("mediatek/mt7932/policy/world-XZ.bin", manifest_text)
        self.assertIn("mediatek/j700-mt7932-bdaddr.bin", manifest_text)
        # Hard invariant: NEVER emit device-private root key!
        self.assertNotIn("msrk", manifest_text.lower())

        # Verify resealed Mesa calibration bytes match omarchy_mesa expected output.
        with tarfile.open(output / "vendorfw/firmware.tar", mode="r:") as tf:
            mesa_bytes = tf.extractfile("apple/mesacal-j700.bin").read()
            self.assertEqual(mesa_bytes, mesa_sealed())

    def test_neo_required_vs_optional_peripheral_rules(self):
        self._patch_synthetic_policy_pins()

        # Optional radio policy failure keeps BT/radio firmware and warns.
        b1, o1, r1 = self._new_dirs("neo-opt-policy")
        pins1 = self._populate_neo_bundle(
            b1, required_peripherals=[], optional_peripherals=["radio", "touch-id"], break_policy=True, include_isc=False
        )
        rc, payload = self._run_with_subprocess_banned(b1, o1, r1, pinned_25g83_pins=pins1)
        self.assertEqual(rc, 0, payload)
        warning_codes = {w["code"] for w in payload["warnings"]}
        self.assertIn("neo_wifi_policy_optional_unavailable", warning_codes)
        self.assertIn("neo_touch_id_optional_unavailable", warning_codes)
        manifest_text = (o1 / "vendorfw/manifest.txt").read_text(encoding="utf-8")
        self.assertIn("mediatek/j700-mt7932-bdaddr.bin", manifest_text)
        self.assertNotIn("mediatek/mt7932/policy/world-XZ.bin", manifest_text)

        # Required radio policy failure fails closed and leaves output empty.
        b2, o2, r2 = self._new_dirs("neo-req-radio")
        pins2 = self._populate_neo_bundle(
            b2, required_peripherals=["radio"], optional_peripherals=["touch-id"], break_policy=True, include_isc=False
        )
        rc2, payload2 = self._run_with_subprocess_banned(b2, o2, r2, pinned_25g83_pins=pins2)
        self.assertEqual(rc2, 1)
        self.assertEqual(payload2["error"]["code"], "neo_radio_firmware_failed")
        self.assertEqual(os.listdir(o2), [])

        # Required wifi/bluetooth on j700ap also enforces Neo radio (B7e).
        b2b, o2b, r2b = self._new_dirs("neo-req-wifi")
        self._populate_neo_bundle(
            b2b, required_peripherals=["wifi"], optional_peripherals=["touch-id"], include_radio=False, include_isc=False
        )
        rc2b, payload2b = self._run_with_subprocess_banned(b2b, o2b, r2b)
        self.assertEqual(rc2b, 1)
        self.assertEqual(payload2b["error"]["code"], "neo_radio_firmware_failed")

        # Required touch-id fails closed when spi2 is present and carved calibration is missing.
        b3, o3, r3 = self._new_dirs("neo-req-touchid")
        self._populate_neo_bundle(
            b3, required_peripherals=["touch-id"], optional_peripherals=["radio"], include_radio=False, include_spi2=True, include_isc=False
        )
        rc3, payload3 = self._run_with_subprocess_banned(b3, o3, r3)
        self.assertEqual(rc3, 1)
        self.assertEqual(payload3["error"]["code"], "neo_touch_id_failed")
        self.assertEqual(os.listdir(o3), [])

        # J700 variant WITHOUT spi2 cleanly skips Touch ID even when touch-id is required.
        b4, o4, r4 = self._new_dirs("neo-no-spi2")
        self._populate_neo_bundle(
            b4, required_peripherals=["touch-id"], optional_peripherals=["radio"], include_radio=False, include_spi2=False, include_isc=False
        )
        rc4, payload4 = self._run_with_subprocess_banned(b4, o4, r4)
        self.assertEqual(rc4, 0, payload4)
        self.assertNotIn("apple/mesacal-j700.bin", (o4 / "vendorfw/manifest.txt").read_text(encoding="utf-8"))

    def test_recovery_inputs_multitouch_als_asmedia_fallback_and_non_neo_strict_checks(self):
        # 1. recovery_inputs.multitouch_files + als_files + asmedia fallback after corrupt kernelcache (B7a, B7d)
        bundle, output, result_file = self._new_dirs("rec-fallbacks")
        m = _base_manifest(
            required_peripherals=["multitouch", "als", "asmedia"],
        )
        m["ioreg_snapshots"]["wlan_plist"] = _write_bundle_file(
            bundle, "ioreg_snapshots/wlan.plist", plistlib.dumps([]), "ioreg_snapshot"
        )
        m["recovery_inputs"]["multitouch_files"] = [
            _write_bundle_file(
                bundle,
                "recovery_inputs/multitouch/j314s/Multitouch.im4p",
                _make_trackpad_mtfw_im4p("C1FD0,0"),
                "recovery_input",
            )
        ]
        m["recovery_inputs"]["als_files"] = [
            _write_bundle_file(bundle, "recovery_inputs/als/aop-als-cal.bin", b"RECOVERY_ALS_CAL", "recovery_input")
        ]
        m["ipsw_inputs"]["kernelcache"] = _write_bundle_file(
            bundle, "ipsw_inputs/kernelcache/kernelcache.release.mac13g", b"NOT_AN_IM4P", "ipsw_input"
        )
        m["recovery_inputs"]["asmedia_files"] = [
            _write_bundle_file(
                bundle, "recovery_inputs/asmedia/asm2214a-apple.bin", b"\xCC" * 0x18000, "recovery_input"
            )
        ]
        _write_manifest(bundle, m)
        rc, payload = self._run_with_subprocess_banned(bundle, output, result_file)
        self.assertEqual(rc, 0, payload)
        manifest_text = (output / "vendorfw/manifest.txt").read_text(encoding="utf-8")
        self.assertIn("apple/tpmtfw-j314s.bin", manifest_text)
        self.assertIn("apple/aop-als-cal.bin", manifest_text)
        self.assertIn("asmedia/asm2214a-apple.bin", manifest_text)
        self.assertIn("kernel_firmware_optional_unavailable", {w["code"] for w in payload["warnings"]})

        # 2. Non-Neo missing wlan_plist fails closed (both with required wifi and with empty required_peripherals)
        b2, o2, r2 = self._new_dirs("no-wlan-plist")
        m2 = _base_manifest(required_peripherals=["wifi"])
        m2["recovery_inputs"]["wifi_files"] = [
            _write_bundle_file(b2, "recovery_inputs/wifi/C-4387__s-C2/j314s.trx", b"wifi", "recovery_input")
        ]
        _write_manifest(b2, m2)
        rc2, payload2 = self._run_with_subprocess_banned(b2, o2, r2)
        self.assertEqual(rc2, 1)
        self.assertEqual(payload2["error"]["code"], "wifi_firmware_failed")

        b2b, o2b, r2b = self._new_dirs("no-wlan-plist-empty-req")
        m2b = _base_manifest(required_peripherals=[])
        _write_manifest(b2b, m2b)
        rc2b, payload2b = self._run_with_subprocess_banned(b2b, o2b, r2b)
        self.assertEqual(rc2b, 1)
        self.assertEqual(payload2b["error"]["code"], "wifi_firmware_failed")

        # 3. Non-Neo required als with HmCA alone (missing aop-als-cal.bin) fails closed (B7c)
        b3, o3, r3 = self._new_dirs("hmca-only-als")
        m3 = _base_manifest(required_peripherals=["als"])
        m3["ioreg_snapshots"]["wlan_plist"] = _write_bundle_file(
            b3, "ioreg_snapshots/wlan.plist", plistlib.dumps([]), "ioreg_snapshot"
        )
        m3["isc_factory"]["hmca_records"] = [
            _write_bundle_file(b3, "isc_factory/hmca/HmCA0001", b"HMCA_ONLY", "isc_factory")
        ]
        _write_manifest(b3, m3)
        rc3, payload3 = self._run_with_subprocess_banned(b3, o3, r3)
        self.assertEqual(rc3, 1)
        self.assertEqual(payload3["error"]["code"], "als_firmware_failed")


class OutputContractVerificationTests(unittest.TestCase):
    @staticmethod
    def _build_cpio(records: list[tuple[str, int, int, int, bytes]]) -> bytes:
        buf = bytearray()
        for name, mode, ino, nlink, payload in records:
            pad = (4 - (len(buf) & 3)) & 3
            buf.extend(b"\x00" * pad)
            hdr = [ino, mode, 0, 0, nlink, 0, len(payload), 0, 0, 0, 0, len(name) + 1, 0]
            buf.extend(b"070701" + b"".join(f"{v:08x}".encode("ascii") for v in hdr))
            buf.extend(name.encode("ascii") + b"\x00")
            pad2 = (4 - (len(buf) & 3)) & 3
            buf.extend(b"\x00" * pad2)
            buf.extend(payload)
        pad = (4 - (len(buf) & 3)) & 3
        buf.extend(b"\x00" * pad)
        hdr = [999, 0o100644, 0, 0, 1, 0, 0, 0, 0, 0, 0, len("TRAILER!!!") + 1, 0]
        buf.extend(b"070701" + b"".join(f"{v:08x}".encode("ascii") for v in hdr))
        buf.extend(b"TRAILER!!!\x00")
        pad2 = (4 - (len(buf) & 3)) & 3
        buf.extend(b"\x00" * pad2)
        return bytes(buf)

    def test_cpio_accepts_data_on_first_or_last_link_and_rejects_two_data_links_and_mode_mismatch(self):
        payload = b"SHARED_CPIO_DATA"
        sha = hashlib.sha256(payload).hexdigest()
        manifest_bytes = f"FILE a.bin SHA256 {sha}\nLINK b.bin a.bin\n".encode("ascii")
        manifest_entries = {"a.bin": ("FILE", sha), "b.bin": ("LINK", "a.bin")}

        # Standard SVR4 newc (data on LAST link b.bin, zero on first link a.bin) passes! (B5)
        cpio_last = self._build_cpio(
            [
                ("vendorfw", 0o040755, 1, 1, b""),
                ("vendorfw/a.bin", 0o100644, 2, 2, b""),
                ("vendorfw/b.bin", 0o100644, 2, 2, payload),
                ("vendorfw/.vendorfw.manifest", 0o100644, 3, 1, manifest_bytes),
            ]
        )
        entries, emb = worker._parse_cpio_entries(cpio_last)
        worker._cross_check_firmware_archives(manifest_bytes, manifest_entries, manifest_entries, entries, emb)

        # Two data-bearing links on same inode rejected (B5)
        cpio_two = self._build_cpio(
            [
                ("vendorfw", 0o040755, 1, 1, b""),
                ("vendorfw/a.bin", 0o100644, 2, 2, payload),
                ("vendorfw/b.bin", 0o100644, 2, 2, payload),
                ("vendorfw/.vendorfw.manifest", 0o100644, 3, 1, manifest_bytes),
            ]
        )
        with self.assertRaisesRegex(worker.OfflineWorkerError, "multiple CPIO hardlink entries"):
            worker._parse_cpio_entries(cpio_two)

        # Mismatched permission modes on same inode rejected (B6d)
        cpio_mode = self._build_cpio(
            [
                ("vendorfw", 0o040755, 1, 1, b""),
                ("vendorfw/a.bin", 0o100644, 2, 2, payload),
                ("vendorfw/b.bin", 0o100755, 2, 2, b""),
                ("vendorfw/.vendorfw.manifest", 0o100644, 3, 1, manifest_bytes),
            ]
        )
        with self.assertRaisesRegex(worker.OfflineWorkerError, "inconsistent CPIO inode group"):
            worker._parse_cpio_entries(cpio_mode)

        # CPIO directory outside vendorfw/ rejected (B6b)
        cpio_outside = self._build_cpio(
            [
                ("etc", 0o040755, 1, 1, b""),
                ("vendorfw", 0o040755, 2, 1, b""),
                ("vendorfw/.vendorfw.manifest", 0o100644, 3, 1, manifest_bytes),
            ]
        )
        with self.assertRaisesRegex(worker.OfflineWorkerError, "outside vendorfw"):
            worker._parse_cpio_entries(cpio_outside)

        # CPIO entry missing parent directory rejected (B6b)
        cpio_missing_parent = self._build_cpio(
            [
                ("vendorfw", 0o040755, 1, 1, b""),
                ("vendorfw/sub/a.bin", 0o100644, 2, 1, payload),
                ("vendorfw/.vendorfw.manifest", 0o100644, 3, 1, manifest_bytes),
            ]
        )
        with self.assertRaisesRegex(worker.OfflineWorkerError, "missing parent directory"):
            worker._parse_cpio_entries(cpio_missing_parent)

        # Distinct FILE roots sharing a CPIO inode rejected (B6c)
        two_files_manifest = f"FILE a.bin SHA256 {sha}\nFILE b.bin SHA256 {sha}\n".encode("ascii")
        two_files_entries = {"a.bin": ("FILE", sha), "b.bin": ("FILE", sha)}
        cpio_shared_roots = self._build_cpio(
            [
                ("vendorfw", 0o040755, 1, 1, b""),
                ("vendorfw/a.bin", 0o100644, 2, 2, payload),
                ("vendorfw/b.bin", 0o100644, 2, 2, b""),
                ("vendorfw/.vendorfw.manifest", 0o100644, 3, 1, two_files_manifest),
            ]
        )
        entries_sr, emb_sr = worker._parse_cpio_entries(cpio_shared_roots)
        with self.assertRaisesRegex(worker.OfflineWorkerError, "distinct manifest FILE entries"):
            worker._cross_check_firmware_archives(
                two_files_manifest, two_files_entries, two_files_entries, entries_sr, emb_sr
            )

    def test_tar_duplicate_dir_length_caps_and_long_path_fallback_pax(self):
        # Duplicate TAR directory rejected (B6a)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            for _ in range(2):
                d = tarfile.TarInfo("brcm")
                d.type = tarfile.DIRTYPE
                tf.addfile(d)
            f = tarfile.TarInfo("brcm/a.bin")
            f.size = 1
            tf.addfile(f, io.BytesIO(b"x"))
        with self.assertRaisesRegex(worker.OfflineWorkerError, "duplicate entry"):
            worker._verify_firmware_tar_bytes(buf.getvalue())

        # Over-long component (>255) and path (>1024) rejected (B6e)
        with self.assertRaisesRegex(worker.OfflineWorkerError, "255 bytes"):
            worker._normalize_archive_member_path("brcm/" + "a" * 256, "firmware.tar")
        with self.assertRaisesRegex(worker.OfflineWorkerError, "1024 bytes"):
            worker._normalize_archive_member_path("/".join(["a" * 200] * 6), "firmware.tar")

        # Long fallback path (>100 chars) succeeds cleanly via PAX_FORMAT (N4)
        long_name = "firmware/wifi/" + ("very_long_segment_" * 6) + "aruba.trx"
        gz = worker._build_deterministic_fallback_tar_gz({long_name: b"LONG_PATH_PAYLOAD"})
        worker._verify_fallback_tar_gz_bytes(gz)


class AtomicResultRollbackTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        os.chmod(self.root, 0o700)
        self.bundle = self.root / "bundle"
        self.output = self.root / "output"
        self.result_dir = self.root / "result"
        for d in (self.bundle, self.output, self.result_dir):
            d.mkdir(mode=0o700)
            os.chmod(d, 0o700)
        self.result_file = self.result_dir / "result.json"

        m = _base_manifest()
        m["ioreg_snapshots"]["wlan_plist"] = _write_bundle_file(
            self.bundle, "ioreg_snapshots/wlan.plist", plistlib.dumps([]), "ioreg_snapshot"
        )
        m["recovery_inputs"]["bluetooth_files"].append(
            _write_bundle_file(
                self.bundle,
                "recovery_inputs/bluetooth/bcm4387c2_PCIE_j314s_USI.bin",
                b"bt-bin",
                "recovery_input",
            )
        )
        _write_manifest(self.bundle, m)
        self.fw = _make_reference_firmware_modules()

    def test_pre_replace_failure_preserves_existing_result_and_rolls_back_output(self):
        self.result_file.write_text('{"previous": true}\n', encoding="utf-8")
        os.chmod(self.result_file, 0o600)
        with mock.patch.object(
            worker,
            "_write_result_json",
            side_effect=worker._ResultWriteError("disk full", result_replaced=False),
        ):
            rc = worker.main(
                ["--bundle", str(self.bundle), "--output", str(self.output), "--result", str(self.result_file)],
                firmware_modules=self.fw,
                install_audit_hook=False,
            )
        self.assertEqual(rc, 1)
        self.assertEqual(self.result_file.read_text(encoding="utf-8"), '{"previous": true}\n')
        self.assertEqual(os.listdir(self.output), [])

    def test_post_replace_fsync_failure_unlinks_result_and_rolls_back_output(self):
        real_atomic_write = worker._atomic_write_at

        def fail_post_replace(dir_fd, name, data, *, mode=0o600):
            real_atomic_write(dir_fd, name, data, mode=mode)
            if name == "result.json":
                raise worker._PostReplaceFsyncError(errno.EIO, "fsync failed")

        with mock.patch.object(worker, "_atomic_write_at", side_effect=fail_post_replace):
            rc = worker.main(
                ["--bundle", str(self.bundle), "--output", str(self.output), "--result", str(self.result_file)],
                firmware_modules=self.fw,
                install_audit_hook=False,
            )
        self.assertEqual(rc, 1)
        self.assertFalse(self.result_file.exists())
        self.assertEqual(os.listdir(self.output), [])

    def test_post_replace_fsync_plus_unlink_failure_keeps_output_consistent(self):
        real_atomic_write = worker._atomic_write_at

        def fail_post_replace(dir_fd, name, data, *, mode=0o600):
            real_atomic_write(dir_fd, name, data, mode=mode)
            if name == "result.json":
                raise worker._PostReplaceFsyncError(errno.EIO, "fsync failed")

        with mock.patch.object(worker, "_atomic_write_at", side_effect=fail_post_replace), mock.patch.object(
            worker, "_rollback_published_result", return_value=(False, ["unlink result: EPERM"])
        ):
            rc = worker.main(
                ["--bundle", str(self.bundle), "--output", str(self.output), "--result", str(self.result_file)],
                firmware_modules=self.fw,
                install_audit_hook=False,
            )
        self.assertEqual(rc, 1)
        # Because unlinking ok:true result failed, published firmware MUST remain intact!
        self.assertTrue(self.result_file.exists())
        self.assertTrue((self.output / "vendorfw/firmware.tar").is_file())

    def test_post_unlink_fsync_failure_still_rolls_back_outputs_and_reports_error(self):
        real_atomic_write = worker._atomic_write_at

        def fail_post_replace(dir_fd, name, data, *, mode=0o600):
            real_atomic_write(dir_fd, name, data, mode=mode)
            if name == "result.json":
                raise worker._PostReplaceFsyncError(errno.EIO, "fsync failed")

        # Simulate unlink succeeding (result_removed=True) while post-unlink fsync fails (B8c).
        def unlink_then_fsync_fail(result_dir_fd, result_name):
            os.unlink(result_name, dir_fd=result_dir_fd)
            return True, ["fsync result dir: EIO"]

        stderr_capture = io.StringIO()
        with mock.patch.object(worker, "_atomic_write_at", side_effect=fail_post_replace), mock.patch.object(
            worker, "_rollback_published_result", side_effect=unlink_then_fsync_fail
        ), contextlib.redirect_stderr(stderr_capture):
            rc = worker.main(
                ["--bundle", str(self.bundle), "--output", str(self.output), "--result", str(self.result_file)],
                firmware_modules=self.fw,
                install_audit_hook=False,
            )
        self.assertEqual(rc, 1)
        self.assertFalse(self.result_file.exists())
        self.assertEqual(os.listdir(self.output), [])
        self.assertIn("fsync result dir: EIO", stderr_capture.getvalue())

    def test_publish_partial_rename_failure_surfaces_rollback_and_fsync_errors(self):
        real_rename = os.rename
        real_fsync = os.fsync
        real_rmtree = worker._rmtree_at
        rename_failed = False
        fsync_after_fail = 0

        def fail_second_rename(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
            nonlocal rename_failed
            if src == "asahi" and dst == "asahi":
                rename_failed = True
                raise OSError(errno.ENOSPC, "no space left on device")
            return real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

        def rmtree_with_error(parent_fd, name):
            if rename_failed and name == "vendorfw":
                real_rmtree(parent_fd, name)
                raise OSError(errno.EIO, "rollback vendorfw I/O error")
            return real_rmtree(parent_fd, name)

        def fsync_after_rollback(fd):
            nonlocal fsync_after_fail
            if rename_failed:
                fsync_after_fail += 1
                raise OSError(errno.EIO, "rollback fsync output_dir error")
            return real_fsync(fd)

        with (
            mock.patch.object(os, "rename", side_effect=fail_second_rename),
            mock.patch.object(worker, "_rmtree_at", side_effect=rmtree_with_error),
            mock.patch.object(os, "fsync", side_effect=fsync_after_rollback),
        ):
            with self.assertRaises(worker.OfflineWorkerError) as ctx:
                worker.execute_offline_parse(self.bundle, self.output, firmware_modules=self.fw)
        self.assertEqual(ctx.exception.code, "publish_failed")
        self.assertIn("rollback failed", ctx.exception.safe_message)
        self.assertIn("rollback vendorfw", ctx.exception.safe_message)
        self.assertIn("fsync output_dir", ctx.exception.safe_message)
        self.assertEqual(fsync_after_fail, 1)
        self.assertEqual(os.listdir(self.output), [])

    def test_stage_fd_close_failure_does_not_abort_rollback_or_double_close(self):
        real_rename = os.rename
        real_close = os.close
        real_fsync = os.fsync
        real_open = os.open

        # Case 1: partial rename fails AND closing stage_fd raises OSError -> rollback & fsync still run.
        rename_failed = False
        stage_fd_active: int | None = None
        stage_close_calls = 0
        rollback_fsync_count = 0

        def open_tracking(path, flags, mode=0o777, *, dir_fd=None):
            nonlocal stage_fd_active
            fd = real_open(path, flags, mode, dir_fd=dir_fd)
            if not rename_failed and isinstance(path, str) and path.startswith(".omarchy-publish-"):
                stage_fd_active = fd
            return fd

        def fail_second_rename(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
            nonlocal rename_failed
            if src == "asahi" and dst == "asahi":
                rename_failed = True
                raise OSError(errno.ENOSPC, "no space left on device")
            return real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

        def fail_stage_close(fd):
            nonlocal stage_fd_active, stage_close_calls
            if rename_failed and stage_fd_active is not None and fd == stage_fd_active:
                stage_close_calls += 1
                stage_fd_active = None
                real_close(fd)
                raise OSError(errno.EIO, "stage close I/O error")
            return real_close(fd)

        def track_fsync(fd):
            nonlocal rollback_fsync_count
            if rename_failed:
                rollback_fsync_count += 1
            return real_fsync(fd)

        with (
            mock.patch.object(os, "open", side_effect=open_tracking),
            mock.patch.object(os, "rename", side_effect=fail_second_rename),
            mock.patch.object(os, "close", side_effect=fail_stage_close),
            mock.patch.object(os, "fsync", side_effect=track_fsync),
        ):
            with self.assertRaises(worker.OfflineWorkerError) as ctx:
                worker.execute_offline_parse(self.bundle, self.output, firmware_modules=self.fw)
        self.assertEqual(stage_close_calls, 1)
        self.assertGreaterEqual(rollback_fsync_count, 1)
        self.assertIn("close stage_dir", ctx.exception.safe_message)
        self.assertEqual(os.listdir(self.output), [])

        # Case 2: normal post-rename os.close(stage_fd) raises OSError -> NOT double-closed in except!
        stage_fd_2: int | None = None
        close_attempts_2 = 0
        opened_after_close_2 = False

        def open_tracking_2(path, flags, mode=0o777, *, dir_fd=None):
            nonlocal stage_fd_2, opened_after_close_2
            fd = real_open(path, flags, mode, dir_fd=dir_fd)
            if isinstance(path, str) and path.startswith(".omarchy-publish-"):
                stage_fd_2 = fd
            elif close_attempts_2 > 0 and fd == stage_fd_2:
                opened_after_close_2 = True
            return fd

        def fail_normal_stage_close(fd):
            nonlocal close_attempts_2
            if stage_fd_2 is not None and fd == stage_fd_2 and not opened_after_close_2:
                close_attempts_2 += 1
                real_close(fd)
                raise OSError(errno.EIO, "post-rename stage close failed")
            return real_close(fd)

        with (
            mock.patch.object(os, "open", side_effect=open_tracking_2),
            mock.patch.object(os, "close", side_effect=fail_normal_stage_close),
        ):
            with self.assertRaises(OSError):
                worker.execute_offline_parse(self.bundle, self.output, firmware_modules=self.fw)
        self.assertEqual(close_attempts_2, 1)
        self.assertEqual(os.listdir(self.output), [])

        # R3-N4: Long primary error never truncates "; rollback failed: ..." tail.
        combined = worker._format_error_with_rollback("X" * 900, ["rollback vendorfw: EIO"])
        self.assertLessEqual(len(combined), worker.MAX_ERROR_MESSAGE_CHARS)
        self.assertTrue(combined.endswith("; rollback failed: rollback vendorfw: EIO"))

    def test_schema_v1_total_byte_cap_and_utf8_path_component_bounds(self):
        # R3-N3: Unpaired UTF-8 surrogate raises InvalidBundleError (not UnicodeEncodeError).
        with self.assertRaisesRegex(worker.InvalidBundleError, "invalid UTF-8"):
            worker._validate_relative_bundle_path("recovery_inputs/bluetooth/bad\ud800.bin", "recovery_inputs")
        # R2-B3: Python total bundle byte limit matches Swift (1024 MiB exact).
        self.assertEqual(worker.MAX_TOTAL_BUNDLE_BYTES, 1024 << 20)
        sha = "a" * 64

        def manifest_with_sizes(rec_size: int, ipsw_size: int, wifi_size: int) -> dict[str, object]:
            m = _base_manifest()
            m["recovery_inputs"]["kernel_files"] = [
                {
                    "relative_path": "recovery_inputs/kernel/kernelcache.part1",
                    "size_bytes": rec_size // 2,
                    "sha256": sha,
                    "category": "recovery_input",
                },
                {
                    "relative_path": "recovery_inputs/kernel/kernelcache.part2",
                    "size_bytes": rec_size - (rec_size // 2),
                    "sha256": sha,
                    "category": "recovery_input",
                },
            ]
            m["ipsw_inputs"]["kernelcache"] = {
                "relative_path": "ipsw_inputs/kernelcache/kernelcache.release.test",
                "size_bytes": ipsw_size // 2,
                "sha256": sha,
                "category": "ipsw_input",
            }
            fud_rem = ipsw_size - (ipsw_size // 2)
            fud_chunk = fud_rem // 4
            m["ipsw_inputs"]["fud_firmware_files"] = [
                {
                    "relative_path": f"ipsw_inputs/fud_firmware/j314s/part{idx}.im4p",
                    "size_bytes": fud_chunk if idx < 3 else fud_rem - 3 * fud_chunk,
                    "sha256": sha,
                    "category": "ipsw_input",
                }
                for idx in range(4)
            ]
            if wifi_size > 0:
                m["installed_system_wifi"] = {
                    "source_volume_read_only": True,
                    "files": [
                        {
                            "relative_path": "installed_system_wifi/C-4387__s-C2/a.trx",
                            "size_bytes": wifi_size,
                            "sha256": sha,
                            "category": "installed_system_wifi",
                        }
                    ],
                }
            return m

        # Exact 1024 MiB passes; 1024 MiB + 1 fails.
        worker.parse_manifest_json(manifest_with_sizes(512 << 20, 512 << 20, 0))
        with self.assertRaisesRegex(worker.InvalidBundleError, "total byte cap"):
            worker.parse_manifest_json(manifest_with_sizes(512 << 20, 512 << 20, 1))

        # Exact 255-byte ASCII and multibyte UTF-8 components pass; 256-byte components fail.
        prefix = "recovery_inputs/bluetooth/"
        worker._validate_relative_bundle_path(prefix + "a" * 255, "recovery_inputs")
        with self.assertRaisesRegex(worker.InvalidBundleError, "unsafe bundle path component"):
            worker._validate_relative_bundle_path(prefix + "a" * 256, "recovery_inputs")

        utf8_255 = "é" * 127 + "a"  # 255 UTF-8 bytes
        utf8_256 = "é" * 128  # 256 UTF-8 bytes (len == 128 chars!)
        self.assertEqual(len(utf8_255.encode("utf-8")), 255)
        self.assertEqual(len(utf8_256.encode("utf-8")), 256)
        worker._validate_relative_bundle_path(prefix + utf8_255, "recovery_inputs")
        with self.assertRaisesRegex(worker.InvalidBundleError, "unsafe bundle path component"):
            worker._validate_relative_bundle_path(prefix + utf8_256, "recovery_inputs")

        # Exact 1024-byte UTF-8 total path passes; 1025-byte UTF-8 total path fails.
        seg200 = "a" * 200
        # len("recovery_inputs/") = 16; 4*200 + 4 slashes = 804; 16 + 804 = 820 -> 204 bytes left
        path_1024 = "recovery_inputs/" + "/".join([seg200] * 4) + "/" + ("b" * 204)
        self.assertEqual(len(path_1024.encode("utf-8")), 1024)
        worker._validate_relative_bundle_path(path_1024, "recovery_inputs")
        with self.assertRaisesRegex(worker.InvalidBundleError, "invalid relative bundle path"):
            worker._validate_relative_bundle_path(path_1024 + "c", "recovery_inputs")
        # Multibyte path whose char count < 1024 but UTF-8 byte length == 1025 fails!
        utf8_1025 = "recovery_inputs/" + "/".join([seg200] * 4) + "/" + ("é" * 102) + "x"
        self.assertEqual(len(utf8_1025.encode("utf-8")), 1025)
        self.assertLess(len(utf8_1025), 1024)
        with self.assertRaisesRegex(worker.InvalidBundleError, "invalid relative bundle path"):
            worker._validate_relative_bundle_path(utf8_1025, "recovery_inputs")


class RealLockedAsahiFirmwareIntegrationTests(unittest.TestCase):
    EXPECTED_28_SHA256 = "0cf1aa87760f90a545298b7cef737c9b497f2cad421d79ac59f557a81f2eb146"

    def _extract_locked_28_asahi_firmware(self, dest_root: Path) -> None:
        actual_sha = hashlib.sha256(CACHED_28_ENGINE.read_bytes()).hexdigest()
        self.assertEqual(actual_sha, self.EXPECTED_28_SHA256, "locked .28 archive SHA-256 mismatch")
        with tarfile.open(CACHED_28_ENGINE, "r:*") as tf:
            for member in tf.getmembers():
                clean = member.name.lstrip("./")
                if clean.startswith("asahi_firmware/") and clean.endswith(".py") and "/._" not in clean:
                    dest = dest_root / clean
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    stream = tf.extractfile(member)
                    assert stream is not None
                    dest.write_bytes(stream.read())

    @unittest.skipUnless(CACHED_28_ENGINE.is_file(), "locked .28 engine cache not present")
    def test_real_locked_28_j715_full_stack_wifi_bt_isp_multitouch_kernel_asmedia_als(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            os.chmod(root, 0o700)
            extracted = root / "asahi_pkg"
            extracted.mkdir(mode=0o700)
            self._extract_locked_28_asahi_firmware(extracted)

            bundle = root / "bundle"
            output = root / "output"
            result_dir = root / "result"
            for d in (bundle, output, result_dir):
                d.mkdir(mode=0o700)
                os.chmod(d, 0o700)

            m = _base_manifest(
                device_class="j715ap",
                device_identifier="apple,j715",
                chip_id="0x8132",
                required_peripherals=["wifi", "bluetooth", "camera", "multitouch", "asmedia", "als"],
            )
            bt_blob = b"REAL_28_BT_BLOB"
            m["recovery_inputs"]["bluetooth_files"] = [
                _write_bundle_file(bundle, "recovery_inputs/bluetooth/bcm4388c2_PCIE_aruba_USI.bin", bt_blob, "recovery_input"),
                _write_bundle_file(bundle, "recovery_inputs/bluetooth/bcm4388c2_PCIE_aruba_USI.ptb", bt_blob, "recovery_input"),
            ]
            m["installed_system_wifi"] = {
                "source_volume_read_only": True,
                "files": [
                    _write_bundle_file(bundle, "installed_system_wifi/C-4388__s-C2/aruba.trx", b"c2-trx", "installed_system_wifi"),
                    _write_bundle_file(bundle, "installed_system_wifi/C-4388__s-C2/aruba.clmb", b"c2-clmb", "installed_system_wifi"),
                    _write_bundle_file(bundle, "installed_system_wifi/C-4388__s-C2/P-aruba_M-SPPR.txt", b"nvram=1\n", "installed_system_wifi"),
                ],
            }
            m["ioreg_snapshots"]["wlan_plist"] = _write_bundle_file(
                bundle, "ioreg_snapshots/wlan.plist", _make_wlan_plist("aruba"), "ioreg_snapshot"
            )
            m["recovery_inputs"]["camera_daemons"] = [
                _write_bundle_file(
                    bundle,
                    "recovery_inputs/usr/libexec/appleh16camerad",
                    _make_isp_blob(omarchy_isp.IMX958_2224, 0x77) + _make_isp_blob(omarchy_isp.IMX958_2226, 0x88),
                    "recovery_input",
                )
            ]
            m["ipsw_inputs"]["fud_firmware_files"] = [
                _write_bundle_file(
                    bundle,
                    "ipsw_inputs/fud_firmware/j715/Multitouch.im4p",
                    _make_trackpad_mtfw_im4p("C1FD0,0"),
                    "ipsw_input",
                )
            ]
            m["ipsw_inputs"]["kernelcache"] = _write_bundle_file(
                bundle,
                "ipsw_inputs/kernelcache/kernelcache.release.mac16g",
                _make_synthetic_kernelcache(b"\x5A" * 0x18000),
                "ipsw_input",
            )
            m["ioreg_snapshots"]["als_plist"] = _write_bundle_file(
                bundle, "ioreg_snapshots/als.plist", _make_non_neo_als_plist(b"REAL_28_ALS_CAL"), "ioreg_snapshot"
            )
            m["isc_factory"]["hmca_records"] = [
                _write_bundle_file(bundle, "isc_factory/hmca/HmCA0001", b"REAL_28_HMCA", "isc_factory")
            ]
            _write_manifest(bundle, m)

            code = (
                "import sys; "
                "import omarchy_offline_firmware_worker as w; "
                f"rc = w.main(['--bundle', {str(bundle)!r}, '--output', {str(output)!r}, '--result', {str(result_dir / 'result.json')!r}]); "
                "assert 'asahi_firmware.als' not in sys.modules; "
                "raise SystemExit(rc)"
            )
            env = {
                "PATH": "/usr/bin:/bin",
                "PYTHONPATH": f"{SRC_DIR}:{extracted}",
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONNOUSERSITE": "1",
            }
            proc = subprocess.run([sys.executable, "-B", "-s", "-c", code], env=env, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            res = json.loads((result_dir / "result.json").read_text(encoding="utf-8"))
            self.assertTrue(res["ok"])
            self.assertTrue(res["optional_asmedia_present"])
            manifest_text = (output / "vendorfw/manifest.txt").read_text(encoding="utf-8")
            self.assertIn("brcm/brcmfmac4388c2-pcie.apple,aruba.bin", manifest_text)
            self.assertIn("brcm/brcmbt4388c2-apple,aruba-u.bin", manifest_text)
            self.assertIn("LINK brcm/brcmbt4388c2-apple,aruba-u.ptb brcm/brcmbt4388c2-apple,aruba-u.bin", manifest_text)
            self.assertIn("apple/isp_2224_01XX.dat", manifest_text)
            self.assertIn("apple/isp_2226_02XX.dat", manifest_text)
            self.assertIn("apple/tpmtfw-j715.bin", manifest_text)
            self.assertIn("asmedia/asm2214a-apple.bin", manifest_text)
            self.assertIn("apple/aop-als-cal.bin", manifest_text)
            self.assertIn("apple/HmCA0001", manifest_text)
            self.assertTrue((output / "vendorfw/u-boot/asmedia/asm2214a-apple.bin").is_file())

    @unittest.skipUnless(CACHED_28_ENGINE.is_file(), "locked .28 engine cache not present")
    def test_real_locked_28_neo_isp_c1fe_trackpad_als_mesa_fsc2_with_audit_hook(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            os.chmod(root, 0o700)
            extracted = root / "asahi_pkg"
            extracted.mkdir(mode=0o700)
            self._extract_locked_28_asahi_firmware(extracted)

            bundle = root / "bundle"
            output = root / "output"
            result_dir = root / "result"
            for d in (bundle, output, result_dir):
                d.mkdir(mode=0o700)
                os.chmod(d, 0o700)

            m = _base_manifest(
                device_class="j700ap",
                device_identifier="apple,j700",
                chip_id="0x8140",
                required_peripherals=["camera", "multitouch", "als", "touch-id"],
                optional_peripherals=["radio"],
            )
            m["ipsw_inputs"]["fud_firmware_files"] = [
                _write_bundle_file(
                    bundle,
                    "ipsw_inputs/fud_firmware/j700/Multitouch.im4p",
                    _make_trackpad_mtfw_im4p("C1FE0,0"),
                    "ipsw_input",
                )
            ]
            m["recovery_inputs"]["camera_daemons"] = [
                _write_bundle_file(
                    bundle,
                    "recovery_inputs/usr/libexec/appleh16camerad",
                    _make_isp_blob(omarchy_isp.SetFile(0x558, 0x19210106, "1921_01XX", 0xAD40), 0x21)
                    + _make_isp_blob(omarchy_isp.SetFile(0x558, 0x19220201, "1922_02XX", 0xAD40), 0x22)
                    + _make_isp_blob(omarchy_isp.IMX558_1925, 0x25),
                    "recovery_input",
                )
            ]
            m["ioreg_snapshots"]["exbright_lsci_plist"] = _write_bundle_file(
                bundle, "ioreg_snapshots/exbright_lsci.plist", _make_exbright_plist(_make_lsci_blob()), "ioreg_snapshot"
            )
            m["ioreg_snapshots"]["arm_io_spi2_plist"] = _write_bundle_file(
                bundle, "ioreg_snapshots/arm_io_spi2.plist", _make_arm_io_plist(with_spi2=True), "ioreg_snapshot"
            )
            m["isc_factory"]["mesa_calibration_record"] = _write_bundle_file(
                bundle, "isc_factory/mesa_calibration.der", mesa_img4(), "isc_factory"
            )
            m["isc_factory"]["seal_record"] = _write_bundle_file(
                bundle, "isc_factory/factory/seal-0000", MESA_SEAL, "isc_factory"
            )
            trust_hex = hashlib.sha256(MESA_TRUST).hexdigest()
            m["isc_factory"]["trust_object"] = _write_bundle_file(
                bundle, f"isc_factory/factory/trustobject-{trust_hex}", MESA_TRUST, "isc_factory"
            )
            m["isc_factory"]["trust_object_current"] = _write_bundle_file(
                bundle, "isc_factory/factory/trustobject-current", MESA_TRUST, "isc_factory"
            )
            _write_manifest(bundle, m)

            code = (
                "import sys; "
                "import omarchy_offline_firmware_worker as w; "
                f"rc = w.main(['--bundle', {str(bundle)!r}, '--output', {str(output)!r}, '--result', {str(result_dir / 'result.json')!r}]); "
                "assert 'asahi_firmware.als' not in sys.modules; "
                "raise SystemExit(rc)"
            )
            env = {
                "PATH": "/usr/bin:/bin",
                "PYTHONPATH": f"{SRC_DIR}:{extracted}",
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONNOUSERSITE": "1",
            }
            proc = subprocess.run([sys.executable, "-B", "-s", "-c", code], env=env, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            res = json.loads((result_dir / "result.json").read_text(encoding="utf-8"))
            self.assertTrue(res["ok"])
            self.assertEqual({w["code"] for w in res["warnings"]}, {"neo_radio_optional_unavailable"})
            manifest_text = (output / "vendorfw/manifest.txt").read_text(encoding="utf-8")
            self.assertIn("apple/tpmtfw-j700.bin", manifest_text)
            self.assertIn("apple/j700-aop-als-cal.bin", manifest_text)
            self.assertIn("apple/isp_1921_01XX.dat", manifest_text)
            self.assertIn("apple/isp_1922_02XX.dat", manifest_text)
            self.assertIn("apple/isp_1925_03XX.dat", manifest_text)
            self.assertIn("apple/mesacal-j700.bin", manifest_text)
            self.assertNotIn("msrk", manifest_text.lower())
            # Verify real MultitouchFWCollection produced a real HIDF binary!
            with tarfile.open(output / "vendorfw/firmware.tar", mode="r:") as tf:
                mt_bin = tf.extractfile("apple/tpmtfw-j700.bin").read()
                self.assertTrue(mt_bin.startswith(b"HIDF"))
                mesa_bin = tf.extractfile("apple/mesacal-j700.bin").read()
                self.assertEqual(mesa_bin, mesa_sealed())


class TestCloseFailureAndCeilingAlignment(unittest.TestCase):
    def test_atomic_write_at_close_failure_does_not_double_close(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            os.chmod(root, 0o700)
            dir_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            real_open = os.open
            real_close = os.close
            tmp_fd: int | None = None
            close_counts: dict[int, int] = {}

            def track_open(path, flags, mode=0o777, *, dir_fd=None):
                nonlocal tmp_fd
                fd = real_open(path, flags, mode, dir_fd=dir_fd)
                if isinstance(path, str) and path.startswith(".omarchy-tmp-"):
                    tmp_fd = fd
                return fd

            def fail_tmp_close(fd):
                close_counts[fd] = close_counts.get(fd, 0) + 1
                real_close(fd)
                if tmp_fd is not None and fd == tmp_fd:
                    raise OSError(errno.EIO, "injected close failure")

            try:
                with (
                    mock.patch.object(os, "open", side_effect=track_open),
                    mock.patch.object(os, "close", side_effect=fail_tmp_close),
                ):
                    with self.assertRaises(OSError):
                        worker._atomic_write_at(dir_fd, "target.txt", b"payload", mode=0o600)
                self.assertIsNotNone(tmp_fd)
                self.assertEqual(close_counts.get(tmp_fd, 0), 1)
                self.assertEqual(os.listdir(root), [])
            finally:
                real_close(dir_fd)

    def test_open_or_create_private_subdir_close_failure_closes_next_fd_without_double_close(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            os.chmod(root, 0o700)
            parent_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            real_dup = os.dup
            real_open = os.open
            real_close = os.close
            duped_fd: int | None = None
            opened_fds: list[int] = []
            close_counts: dict[int, int] = {}

            def track_dup(fd):
                nonlocal duped_fd
                new_fd = real_dup(fd)
                duped_fd = new_fd
                return new_fd

            def track_open(path, flags, mode=0o777, *, dir_fd=None):
                fd = real_open(path, flags, mode, dir_fd=dir_fd)
                opened_fds.append(fd)
                return fd

            def fail_first_close(fd):
                close_counts[fd] = close_counts.get(fd, 0) + 1
                real_close(fd)
                if duped_fd is not None and fd == duped_fd:
                    raise OSError(errno.EIO, "injected parent close failure")

            try:
                with (
                    mock.patch.object(os, "dup", side_effect=track_dup),
                    mock.patch.object(os, "open", side_effect=track_open),
                    mock.patch.object(os, "close", side_effect=fail_first_close),
                ):
                    with self.assertRaises(OSError):
                        worker._open_or_create_private_subdir(parent_fd, "a", "b")
                self.assertIsNotNone(duped_fd)
                self.assertEqual(close_counts.get(duped_fd, 0), 1)
                self.assertEqual(len(opened_fds), 1)
                # next_fd must be closed exactly once on unwind (no leak, no double-close).
                self.assertEqual(close_counts.get(opened_fds[0], 0), 1)
            finally:
                real_close(parent_fd)

    def test_stage_vendorfw_close_failure_still_closes_stage_asahi_fd(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            os.chmod(root, 0o700)
            bundle = root / "bundle"
            output = root / "output"
            for d in (bundle, output):
                d.mkdir(mode=0o700)
                os.chmod(d, 0o700)

            m = _base_manifest()
            m["ioreg_snapshots"]["wlan_plist"] = _write_bundle_file(
                bundle, "ioreg_snapshots/wlan.plist", plistlib.dumps([]), "ioreg_snapshot"
            )
            m["recovery_inputs"]["bluetooth_files"] = [
                _write_bundle_file(
                    bundle,
                    "recovery_inputs/bluetooth/bcm4387c2_PCIE_j314s_USI.bin",
                    b"bt-bin",
                    "recovery_input",
                )
            ]
            _write_manifest(bundle, m)

            real_open_sub = worker._open_or_create_private_subdir
            real_close = os.close
            vendor_stage_fd: int | None = None
            asahi_stage_fd: int | None = None
            vendor_closes_after_stage = 0
            asahi_closes_after_stage = 0

            def track_subdir(parent_fd, *components):
                nonlocal vendor_stage_fd, asahi_stage_fd
                fd = real_open_sub(parent_fd, *components)
                if components == ("vendorfw",):
                    vendor_stage_fd = fd
                elif components == ("asahi",):
                    asahi_stage_fd = fd
                return fd

            def fail_vendor_close(fd):
                nonlocal vendor_stage_fd, asahi_stage_fd, vendor_closes_after_stage, asahi_closes_after_stage
                real_close(fd)
                if vendor_stage_fd is not None and asahi_stage_fd is not None and fd == vendor_stage_fd:
                    vendor_closes_after_stage += 1
                    vendor_stage_fd = None
                    raise OSError(errno.EIO, "injected stage_vendorfw_fd close failure")
                if asahi_stage_fd is not None and fd == asahi_stage_fd:
                    asahi_closes_after_stage += 1
                    asahi_stage_fd = None

            fw = _make_reference_firmware_modules()
            with (
                mock.patch.object(worker, "_open_or_create_private_subdir", side_effect=track_subdir),
                mock.patch.object(os, "close", side_effect=fail_vendor_close),
            ):
                with self.assertRaises(OSError):
                    worker.execute_offline_parse(bundle, output, firmware_modules=fw)
            self.assertEqual(vendor_closes_after_stage, 1)
            self.assertEqual(asahi_closes_after_stage, 1)
            self.assertEqual(os.listdir(output), [])

    def test_consumer_aligned_input_and_output_size_ceilings(self):
        self.assertEqual(worker.MAX_PERIPHERAL_FILE_BYTES, 64 << 20)
        self.assertEqual(worker.MAX_BLUETOOTH_FILE_BYTES, 64 << 20)
        self.assertEqual(worker.MAX_KERNEL_FILE_BYTES, 256 << 20)
        self.assertEqual(worker.MAX_ASMEDIA_FILE_BYTES, 16 << 20)
        self.assertEqual(worker.MAX_VENDOR_ARCHIVE_BYTES, 256 << 20)
        self.assertEqual(worker.MAX_MANIFEST_TXT_BYTES, 1 << 20)
        self.assertEqual(worker.MAX_ASMEDIA_OUTPUT_BYTES, 16 << 20)
        self.assertEqual(worker.MAX_FALLBACK_ARCHIVE_BYTES, 512 << 20)

        m = _base_manifest()
        m["recovery_inputs"]["bluetooth_files"] = [
            {
                "relative_path": "recovery_inputs/bluetooth/bcm4387c2_PCIE_j314s_USI.bin",
                "size_bytes": (64 << 20) + 1,
                "sha256": "a" * 64,
                "category": "recovery_input",
            }
        ]
        with self.assertRaises(worker.InvalidBundleError):
            worker.parse_manifest_json(m)

        m_wifi = _base_manifest()
        m_wifi["recovery_inputs"]["wifi_files"] = [
            {
                "relative_path": "recovery_inputs/wifi/C-4387__s-C2/j314s.trx",
                "size_bytes": (64 << 20) + 1,
                "sha256": "c" * 64,
                "category": "recovery_input",
            }
        ]
        with self.assertRaises(worker.InvalidBundleError):
            worker.parse_manifest_json(m_wifi)

        m_sys_wifi = _base_manifest()
        m_sys_wifi["installed_system_wifi"] = {
            "source_volume_read_only": True,
            "files": [
                {
                    "relative_path": "installed_system_wifi/C-4387__s-C2/j314s.trx",
                    "size_bytes": (64 << 20) + 1,
                    "sha256": "d" * 64,
                    "category": "installed_system_wifi",
                }
            ],
        }
        with self.assertRaises(worker.InvalidBundleError):
            worker.parse_manifest_json(m_sys_wifi)

        m2 = _base_manifest()
        m2["recovery_inputs"]["asmedia_files"] = [
            {
                "relative_path": "recovery_inputs/asmedia/asm2214a-apple.bin",
                "size_bytes": (16 << 20) + 1,
                "sha256": "b" * 64,
                "category": "recovery_input",
            }
        ]
        with self.assertRaises(worker.InvalidBundleError):
            worker.parse_manifest_json(m2)

    def test_expected_manifest_sha256_binding_and_result_field(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            os.chmod(root, 0o700)
            bundle = root / "bundle"
            output_ok = root / "output-ok"
            output_bad = root / "output-bad"
            result_dir = root / "result"
            for d in (bundle, output_ok, output_bad, result_dir):
                d.mkdir(mode=0o700)
                os.chmod(d, 0o700)

            m = _base_manifest()
            m["ioreg_snapshots"]["wlan_plist"] = _write_bundle_file(
                bundle, "ioreg_snapshots/wlan.plist", plistlib.dumps([]), "ioreg_snapshot"
            )
            m["recovery_inputs"]["bluetooth_files"] = [
                _write_bundle_file(
                    bundle,
                    "recovery_inputs/bluetooth/bcm4387c2_PCIE_j314s_USI.bin",
                    b"bt-bin",
                    "recovery_input",
                )
            ]
            _write_manifest(bundle, m)
            expected_sha = hashlib.sha256((bundle / worker.MANIFEST_FILENAME).read_bytes()).hexdigest()
            fw = _make_reference_firmware_modules()

            res_ok = result_dir / "ok.json"
            rc_ok = worker.main(
                [
                    "--bundle",
                    str(bundle),
                    "--output",
                    str(output_ok),
                    "--result",
                    str(res_ok),
                    "--expected-manifest-sha256",
                    expected_sha,
                ],
                firmware_modules=fw,
                install_audit_hook=False,
            )
            self.assertEqual(rc_ok, 0)
            payload = json.loads(res_ok.read_text(encoding="utf-8"))
            self.assertEqual(payload["bundle_manifest_sha256"], expected_sha)

            res_bad = result_dir / "bad.json"
            rc_bad = worker.main(
                [
                    "--bundle",
                    str(bundle),
                    "--output",
                    str(output_bad),
                    "--result",
                    str(res_bad),
                    "--expected-manifest-sha256",
                    "0" * 64,
                ],
                firmware_modules=fw,
                install_audit_hook=False,
            )
            self.assertEqual(rc_bad, 2)
            self.assertEqual(os.listdir(output_bad), [])

    def test_fallback_archive_rejects_oversized_uncompressed_tar_even_when_gzip_small(self):
        # Single USTAR entry: 512-byte header + payload (padded to 512) + 1024-byte
        # end-of-archive blocks, rounded up by tarfile to RECORDSIZE (10240).
        limit = 10240
        exact_payload = b"\x00" * (limit - 512 - 1024)
        over_payload = b"\x00" * (limit - 512 - 1024 + 1)
        with unittest.mock.patch.object(worker, "MAX_FALLBACK_ARCHIVE_BYTES", limit):
            gz_bytes = worker._build_deterministic_fallback_tar_gz(
                {"firmware/wifi/zeros.bin": exact_payload}
            )
            self.assertLess(len(gz_bytes), 512)
            with self.assertRaises(worker.OfflineWorkerError) as ctx:
                worker._build_deterministic_fallback_tar_gz(
                    {"firmware/wifi/zeros.bin": over_payload}
                )
        self.assertEqual(ctx.exception.code, "invalid_firmware_output")
        self.assertIn("uncompressed tar exceeds", str(ctx.exception))

    def test_parse_wifi_aliases_validation_and_bounds(self):
        reg = {"C-4388__s-C2/guam.trx"}
        self.assertEqual(worker._parse_wifi_aliases({}, "installed_system_wifi", reg), {})
        valid = {
            "C-4388__s-C2/hostomel.trx": "guam.trx",
            "C-4388__s-C2/mriya.trx": "hostomel.trx",
        }
        self.assertEqual(
            worker._parse_wifi_aliases({"wifi_aliases": valid}, "installed_system_wifi", reg),
            valid,
        )
        sixteen_hops = {f"C-4388__s-C2/h{i}.trx": f"h{i + 1}.trx" for i in range(16)}
        self.assertEqual(
            worker._parse_wifi_aliases({"wifi_aliases": sixteen_hops}, "installed_system_wifi", reg),
            sixteen_hops,
        )
        invalid_inputs = [
            None,
            [],
            {1: "guam.trx"},
            {"C-4388__s-C2/a.trx": 123},
            {"C-4388__s-C2/a.trx": "/etc/passwd"},
            {"C-4388__s-C2/a.trx": "../../etc/passwd"},
            {"C-4388__s-C2/guam.trx": "other.trx"},
            {"C-4388__s-C2/GUAM.trx": "other.trx"},
            {"C-4388__s-C2/a.trx": "b.trx", "C-4388__s-C2/b.trx": "a.trx"},
            {"C-4388__s-C2/alt.trx": "guam.trx", "C-4388__s-C2/ALT.trx": "guam.trx"},
            {f"C-4388__s-C2/h{i}.trx": f"h{i + 1}.trx" for i in range(17)},
        ]
        for bad in invalid_inputs:
            with self.assertRaises(worker.InvalidBundleError):
                worker._parse_wifi_aliases({"wifi_aliases": bad}, "installed_system_wifi", reg)


if __name__ == "__main__":
    unittest.main()
