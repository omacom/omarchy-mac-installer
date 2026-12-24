# SPDX-License-Identifier: MIT
"""Unit tests for the standalone stub & firmware Python worker."""

from __future__ import annotations

import ast
import errno
import hashlib
import io
import json
import logging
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
from unittest.mock import patch

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import omarchy_als  # noqa: E402
import omarchy_apple_aea  # noqa: E402
import omarchy_isp  # noqa: E402
import omarchy_mesa  # noqa: E402
import omarchy_mt7932  # noqa: E402
import omarchy_mt7932_policy  # noqa: E402
import omarchy_stub_worker as worker  # noqa: E402
import omarchy_wifi  # noqa: E402


FORBIDDEN_CONTROL_PLANE_MODULES = frozenset(
    {
        "main",
        "omarchy_runtime",
        "omarchy_planner",
        "omarchy_execution",
        "omarchy_contract",
        "omarchy_stage1",
        "omarchy_image",
        "omarchy_recovery",
        "omarchy_asahi",
        "omarchy_repair",
        "omarchy_firmware",
        "omarchy_chip",
        "omarchy_macho",
        "osinstall",
    }
)

ALLOWED_NON_STDLIB_MODULES = frozenset(
    {
        "asahi_firmware",
        "diskutil",
        "stub",
        "system",
        "util",
        "omarchy_als",
        "omarchy_apple_aea",
        "omarchy_isp",
        "omarchy_mesa",
        "omarchy_mt7932",
        "omarchy_mt7932_policy",
        "omarchy_wifi",
    }
)

PERIPHERAL_MODULES = (
    "omarchy_als",
    "omarchy_apple_aea",
    "omarchy_isp",
    "omarchy_mesa",
    "omarchy_mt7932",
    "omarchy_mt7932_policy",
    "omarchy_wifi",
)

SOURCE_VGID = "11111111-2222-4333-8444-555555555555"
STUB_VGID = "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE"
STUB_PREBOOT_VGID = "66666666-7777-4888-8999-AAAAAAAAAAAA"
PART_UUID = "99999999-AAAA-4BBB-8CCC-DDDDDDDDDDDD"
SOURCE_PART_UUID = "00000000-0000-4000-8000-000000000002"
VALID_IPSW_URL = "https://updates.cdn-apple.com/2026SummerFCS/UniversalMac_26.6.2_25G83_Restore.ipsw"


def _isp_blob(entry, fill_byte):
    aligned = (entry.size + 63) & ~63
    header = struct.pack(
        ">8I",
        entry.magic,
        1,
        0,
        0,
        0x01000000,
        0x00010000,
        0,
        0x03C00000,
    )
    payload = header + bytes([fill_byte]) * (aligned - len(header))
    rem = len(payload) % omarchy_isp.ALIGNMENT
    if rem:
        payload += b"\x00" * (omarchy_isp.ALIGNMENT - rem)
    return payload


class ReferenceCPIO:
    """Matches upstream asahi_firmware/cpio.py newc writer with hardlink nlink backpatching."""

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
        self.fd.write(b"".join(b"%08x" % value for value in hdr))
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
    """Matches upstream asahi_firmware/core.py FWPackage output contract."""

    UBOOT_FILES = {"asmedia/asm2214a-apple.bin"}

    def __init__(self, path):
        self.closed = False
        self.path = path
        self.tar_path = os.path.join(path, "firmware.tar")
        self.cpio_path = os.path.join(path, "firmware.cpio")
        self.tarfile = tarfile.open(self.tar_path, mode="w")
        self.cpiofile = ReferenceCPIO(self.cpio_path)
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


class UpstreamISPBase:
    def __init__(self, source):
        self.fwfiles = []
        self.load(source)

    def files(self):
        return self.fwfiles


def _imported_top_level_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found = set()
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
            if isinstance(node.func, ast.Attribute) and node.func.attr == "import_module":
                raise AssertionError(f"dynamic import_module forbidden in {path.name}")
    return found


class ImportIsolationTests(unittest.TestCase):
    def test_worker_has_zero_control_plane_imports_and_matches_strict_allowlist(self):
        worker_path = SRC_DIR / "omarchy_stub_worker.py"
        imported = _imported_top_level_modules(worker_path)
        self.assertEqual(imported & FORBIDDEN_CONTROL_PLANE_MODULES, set())
        stdlib = set(sys.stdlib_module_names)
        non_stdlib = imported - stdlib
        self.assertTrue(
            non_stdlib.issubset(ALLOWED_NON_STDLIB_MODULES),
            f"unexpected non-stdlib imports: {sorted(non_stdlib - ALLOWED_NON_STDLIB_MODULES)}",
        )
        self.assertTrue(set(PERIPHERAL_MODULES).issubset(non_stdlib))

    def test_peripheral_modules_have_zero_transitive_control_plane_imports(self):
        stdlib = set(sys.stdlib_module_names)
        for name in PERIPHERAL_MODULES:
            module_path = SRC_DIR / f"{name}.py"
            imported = _imported_top_level_modules(module_path)
            self.assertEqual(
                imported & FORBIDDEN_CONTROL_PLANE_MODULES,
                set(),
                f"{name}.py imports control-plane module(s): {imported & FORBIDDEN_CONTROL_PLANE_MODULES}",
            )
            non_stdlib = imported - stdlib
            self.assertTrue(
                non_stdlib.issubset(set(PERIPHERAL_MODULES)),
                f"{name}.py imports unexpected module(s): {non_stdlib}",
            )

    def test_fresh_interpreter_import_loads_no_control_plane_modules(self):
        code = (
            "import json, sys; import omarchy_stub_worker; "
            f"forbidden = {sorted(FORBIDDEN_CONTROL_PLANE_MODULES)!r}; "
            "print(json.dumps([m for m in forbidden if m in sys.modules]))"
        )
        env = {**os.environ, "PYTHONPATH": str(SRC_DIR)}
        result = subprocess.run(
            [sys.executable, "-c", code],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(json.loads(result.stdout), [])


class RequestValidationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        os.chmod(self.root, 0o700)
        self.work_dir = self.root / "work"
        self.output_dir = self.root / "output"
        self.work_dir.mkdir(mode=0o700)
        self.output_dir.mkdir(mode=0o700)

    def _valid_request(self, **overrides):
        req = {
            "schema_version": 1,
            "target_partition": "disk0s4",
            "expected_partition_uuid": PART_UUID,
            "source_os_vgid": SOURCE_VGID,
            "ipsw": {
                "version": "26.6.2",
                "url": VALID_IPSW_URL,
            },
            "work_dir": str(self.work_dir),
            "output_dir": str(self.output_dir),
        }
        req.update(overrides)
        return req

    def test_valid_request_parses_cleanly(self):
        req = worker.parse_request(
            self._valid_request(
                device_class="j715ap",
                expected_disk="disk0",
                expected_partition_uuid=PART_UUID.lower(),
                required_neo_peripherals=["radio"],
            )
        )
        self.assertEqual(req.schema_version, 1)
        self.assertEqual(req.target_partition, "disk0s4")
        self.assertEqual(req.source_os_vgid, SOURCE_VGID)
        self.assertEqual(req.expected_partition_uuid, PART_UUID)
        self.assertEqual(req.required_neo_peripherals, ("radio",))

    def test_rejects_unknown_missing_expected_uuid_and_bad_schema_and_nulls(self):
        with self.assertRaisesRegex(worker.InvalidRequestError, "unknown request keys"):
            worker.parse_request(self._valid_request(extra="nope"))

        for required_key in ("source_os_vgid", "expected_partition_uuid"):
            req = self._valid_request()
            del req[required_key]
            with self.assertRaisesRegex(worker.InvalidRequestError, "missing required"):
                worker.parse_request(req)

        # W10: explicit JSON null for typed optional fields must fail closed
        for opt_key in ("device_class", "expected_disk", "collect_firmware", "required_neo_peripherals", "assets_dir"):
            with self.subTest(opt_key=opt_key):
                with self.assertRaises(worker.InvalidRequestError):
                    worker.parse_request(self._valid_request(**{opt_key: None}))

        for bad_schema in (0, 2, True, "1", None):
            with self.subTest(bad_schema=bad_schema):
                with self.assertRaisesRegex(worker.InvalidRequestError, "schema_version"):
                    worker.parse_request(self._valid_request(schema_version=bad_schema))

    def test_rejects_path_traversal_symlinks_and_non_0700_dirs(self):
        with self.assertRaisesRegex(worker.InvalidRequestError, "path traversal"):
            worker.parse_request(self._valid_request(work_dir=str(self.work_dir) + "/../work"))
        with self.assertRaisesRegex(worker.InvalidRequestError, "absolute path"):
            worker.parse_request(self._valid_request(output_dir="relative/output"))

        sym_work = self.root / "sym-work"
        sym_work.symlink_to(self.work_dir)
        with self.assertRaisesRegex(worker.InvalidRequestError, "symbolic link"):
            worker.parse_request(self._valid_request(work_dir=str(sym_work)))

        sym_parent = self.root / "sym-parent"
        sym_parent.symlink_to(self.root)
        with self.assertRaisesRegex(worker.InvalidRequestError, "symbolic link"):
            worker.parse_request(self._valid_request(output_dir=str(sym_parent / "output")))

        # W3/B5: 0755 and 0500 are NOT exact private 0700 and must be rejected
        for bad_mode in (0o755, 0o500):
            non_private = self.root / f"mode-{bad_mode:04o}"
            non_private.mkdir(mode=0o700)
            os.chmod(non_private, bad_mode)
            self.addCleanup(lambda p=non_private: os.chmod(p, 0o700) if p.exists() else None)
            with self.assertRaisesRegex(worker.InvalidRequestError, "0700"):
                worker.parse_request(self._valid_request(work_dir=str(non_private)))
            with self.assertRaisesRegex(worker.InvalidRequestError, "0700"):
                worker.parse_request(self._valid_request(output_dir=str(non_private)))

        nested_out = self.work_dir / "nested"
        nested_out.mkdir(mode=0o700)
        with self.assertRaisesRegex(worker.InvalidRequestError, "disjoint"):
            worker.parse_request(self._valid_request(output_dir=str(nested_out)))

    def test_w2_b3_rejects_untrusted_malformed_ipsw_urls_suffixes_remote_sha_and_exec_local(self):
        for bad_url in (
            "http://updates.cdn-apple.com/a.ipsw",
            "file:///tmp/a.ipsw",
            "relative.ipsw",
            "https://?x",
            "https://:443/file.ipsw",
            "https://evil.example/UniversalMac_26.6.2.ipsw",
            "https://user:pass@updates.cdn-apple.com/a.ipsw",
            "https://updates.cdn-apple.com:8443/a.ipsw",
            "https://updates.cdn-apple.com/a.ipsw?token=secret",
            "https://updates.cdn-apple.com/a.ipsw?",
            "https://updates.cdn-apple.com/a.ipsw#",
            "https://updates.cdn-apple.com/not-an-ipsw.txt",
        ):
            with self.subTest(bad_url=bad_url):
                with self.assertRaises(worker.InvalidRequestError):
                    worker.parse_request(
                        self._valid_request(ipsw={"version": "26.6.2", "url": bad_url})
                    )

        # B3: ipsw.sha256 with remote HTTPS URL must be rejected instead of silently ignored
        with self.assertRaisesRegex(worker.InvalidRequestError, "local IPSW"):
            worker.parse_request(
                self._valid_request(
                    ipsw={
                        "version": "26.6.2",
                        "url": VALID_IPSW_URL,
                        "sha256": "a" * 64,
                    }
                )
            )

        local_dir = self.root / "local-ipsw"
        local_dir.mkdir(mode=0o700)
        local_ipsw = local_dir / "test.ipsw"
        local_ipsw.write_bytes(b"ipsw-bytes")
        os.chmod(local_ipsw, 0o600)

        # Unpinned local IPSW is rejected
        with self.assertRaisesRegex(worker.InvalidRequestError, "sha256"):
            worker.parse_request(
                self._valid_request(ipsw={"version": "26.6.2", "url": str(local_ipsw)})
            )

        # B3: executable 0700 local IPSW is rejected
        os.chmod(local_ipsw, 0o700)
        with self.assertRaisesRegex(worker.InvalidRequestError, "0400 or 0600"):
            worker.parse_request(
                self._valid_request(
                    ipsw={
                        "version": "26.6.2",
                        "url": str(local_ipsw),
                        "sha256": hashlib.sha256(b"ipsw-bytes").hexdigest(),
                    }
                )
            )
        os.chmod(local_ipsw, 0o600)

        # Pinned local IPSW inside 0700 dir with 0600 file parses cleanly
        req = worker.parse_request(
            self._valid_request(
                ipsw={
                    "version": "26.6.2",
                    "url": str(local_ipsw),
                    "sha256": hashlib.sha256(b"ipsw-bytes").hexdigest(),
                }
            )
        )
        self.assertEqual(req.ipsw.sha256, hashlib.sha256(b"ipsw-bytes").hexdigest())

    def test_w8_rejects_collect_firmware_false_with_neo_requirements(self):
        with self.assertRaisesRegex(worker.InvalidRequestError, "collect_firmware"):
            worker.parse_request(
                self._valid_request(collect_firmware=False, required_neo_peripherals=["radio"])
            )
        with self.assertRaisesRegex(worker.InvalidRequestError, "collect_firmware"):
            worker.parse_request(
                self._valid_request(collect_firmware=False, device_class="j700ap")
            )

    def test_w5_b7_b9_w10_cli_disjointness_case_aliases_duplicate_json_and_redaction(self):
        req_file = self.root / "req.json"
        res_file = self.root / "res.json"

        # W10 & B7: duplicate JSON keys rejected with exit 2 WITHOUT creating/overwriting --result
        dup_json = (
            '{"schema_version": 2, "schema_version": 1, "target_partition": "disk0s4", '
            f'"expected_partition_uuid": "{PART_UUID}", "source_os_vgid": "{SOURCE_VGID}", '
            f'"ipsw": {{"version": "26.6.2", "url": "{VALID_IPSW_URL}"}}, '
            f'"work_dir": "{self.work_dir}", "output_dir": "{self.output_dir}"}}'
        )
        req_file.write_text(dup_json, encoding="utf-8")
        err_buf = io.StringIO()
        with patch.object(sys, "stderr", err_buf):
            rc = worker.main(["--request", str(req_file), "--result", str(res_file)])
        self.assertEqual(rc, 2)
        self.assertFalse(res_file.exists())
        self.assertIn("duplicate JSON key", err_buf.getvalue())

        # B7: malformed JSON preserves pre-existing file at --result (never overwrites before disjointness)
        res_file.write_text("keep-existing-result", encoding="utf-8")
        req_file.write_text("{not valid json", encoding="utf-8")
        rc_bad = worker.main(["--request", str(req_file), "--result", str(res_file)])
        self.assertEqual(rc_bad, 2)
        self.assertEqual(res_file.read_text(encoding="utf-8"), "keep-existing-result")
        res_file.unlink()

        # W5 & B7: --result inside output_dir, equal to --request, case-alias, or equal to local IPSW refused
        req_file.write_text(json.dumps(self._valid_request()), encoding="utf-8")
        out_collision = self.output_dir / "manifest.txt"
        out_collision.write_text("do-not-touch", encoding="utf-8")
        rc = worker.main(["--request", str(req_file), "--result", str(out_collision)])
        self.assertEqual(rc, 2)
        self.assertEqual(out_collision.read_text(encoding="utf-8"), "do-not-touch")
        rc_same = worker.main(["--request", str(req_file), "--result", str(req_file)])
        self.assertEqual(rc_same, 2)
        self.assertEqual(json.loads(req_file.read_text(encoding="utf-8"))["schema_version"], 1)

        # B7: Case-insensitive alias overlap detection (REQ.JSON vs req.json, WORK vs work)
        self.assertTrue(worker._paths_overlap(req_file, self.root / "REQ.JSON"))
        self.assertTrue(worker._paths_overlap(self.work_dir, self.root / "WORK"))
        rc_case = worker.main(["--request", str(req_file), "--result", str(self.root / "REQ.JSON")])
        self.assertEqual(rc_case, 2)
        self.assertEqual(json.loads(req_file.read_text(encoding="utf-8"))["schema_version"], 1)

        # B7: local ipsw.url overlapping --result is rejected without overwriting the IPSW
        ipsw_dir = self.root / "ipsw-box"
        ipsw_dir.mkdir(mode=0o700)
        local_ipsw = ipsw_dir / "pinned.ipsw"
        local_ipsw.write_bytes(b"real-ipsw-bytes")
        os.chmod(local_ipsw, 0o600)
        req_local = self._valid_request(
            ipsw={
                "version": "26.6.2",
                "url": str(local_ipsw),
                "sha256": hashlib.sha256(b"real-ipsw-bytes").hexdigest(),
            }
        )
        req_file.write_text(json.dumps(req_local), encoding="utf-8")
        rc_ipsw_alias = worker.main(["--request", str(req_file), "--result", str(local_ipsw)])
        self.assertEqual(rc_ipsw_alias, 2)
        self.assertEqual(local_ipsw.read_bytes(), b"real-ipsw-bytes")

        # W10 & B9: abbreviated, repeated, and unknown CLI flags with secrets never leak values
        self.assertEqual(worker.main(["--req", str(req_file), "--res", str(res_file)]), 2)
        self.assertEqual(
            worker.main(
                ["--request", str(req_file), "--request", str(req_file), "--result", str(res_file)]
            ),
            2,
        )
        secret_err = io.StringIO()
        with patch.object(sys, "stderr", secret_err):
            rc_unk = worker.main(
                ["--request", str(req_file), "--result", str(res_file), "--token", "CLI_CANARY_99"]
            )
        self.assertEqual(rc_unk, 2)
        self.assertNotIn("CLI_CANARY_99", secret_err.getvalue())

        # W9 & B9: Bearer, Basic, URL query/userinfo, escaped quotes, CalledProcessError & log filter
        msg = worker.sanitize_message(
            'fail\x1b[31m\nAuthorization: Bearer CANARY1 Basic CANARY2 '
            'https://user:CANARY3@example.com/p?access_token=CANARY4 '
            'password="my \\"CANARY5\\" pass" --stdinpass "CANARY6" --token=CANARY7 '
            "Command ['bputil', '-p', 'CANARY8'] returned non-zero exit status 1 " + ("x" * 900)
        )
        for canary in (
            "CANARY1",
            "CANARY2",
            "CANARY3",
            "CANARY4",
            "CANARY5",
            "CANARY6",
            "CANARY7",
            "CANARY8",
        ):
            self.assertNotIn(canary, msg)
        self.assertNotIn("\n", msg)
        self.assertNotIn("\x1b", msg)
        self.assertLessEqual(len(msg), worker.MAX_ERROR_MESSAGE_CHARS)

        cpe_msg = worker.sanitize_message(
            subprocess.CalledProcessError(1, ["/usr/bin/bputil", "-p", "CPE_CANARY"])
        )
        self.assertNotIn("CPE_CANARY", cpe_msg)
        self.assertIn("bputil", cpe_msg)

        # B9: Redacting logging filter scrubs upstream logger messages
        captured_logs: list[str] = []

        class _ListHandler(logging.Handler):
            def emit(self, record):
                captured_logs.append(self.format(record))

        handler = _ListHandler()
        root_logger = logging.getLogger()
        root_logger.addHandler(handler)
        try:
            with worker._redacting_logging():
                logging.getLogger("urlcache").warning(
                    "HEAD failed Authorization: Bearer LOG_CANARY https://u:LOG_PASS@h/a?t=LOG_Q"
                )
        finally:
            root_logger.removeHandler(handler)
        self.assertEqual(len(captured_logs), 1)
        for canary in ("LOG_CANARY", "LOG_PASS", "LOG_Q"):
            self.assertNotIn(canary, captured_logs[0])

        # B9: Redacting logging works on named loggers even when root.handlers == [] (lastResort)
        saved_handlers = list(root_logger.handlers)
        for h in saved_handlers:
            root_logger.removeHandler(h)
        stderr_capture = io.StringIO()
        try:
            with patch.object(sys, "stderr", stderr_capture), worker._redacting_logging():
                logging.getLogger("omarchy_wifi").warning(
                    "Authorization: Bearer %s https://u:LR_PASS@h/a?t=LR_Q",
                    "NO_HANDLER_CANARY",
                )
        finally:
            for h in saved_handlers:
                root_logger.addHandler(h)
        lr_out = stderr_capture.getvalue()
        self.assertIn("[REDACTED]", lr_out)
        for canary in ("NO_HANDLER_CANARY", "LR_PASS", "LR_Q"):
            self.assertNotIn(canary, lr_out)

    def test_module_cli_subprocess_entrypoint(self):
        req_file = self.root / "subproc-req.json"
        res_file = self.root / "subproc-res.json"
        req_file.write_text(json.dumps(self._valid_request(schema_version=99)), encoding="utf-8")
        env = {**os.environ, "PYTHONPATH": str(SRC_DIR)}
        proc = subprocess.run(
            [sys.executable, "-m", "omarchy_stub_worker", "--request", str(req_file), "--result", str(res_file)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)
        payload = json.loads(res_file.read_text(encoding="utf-8"))
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"]["code"], "invalid_request")


class StubWorkerExecutionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        os.chmod(self.root, 0o700)
        self.stub_system = self.root / "stub-system"
        self.stub_recovery = self.root / "stub-recovery"
        self.stub_preboot = self.root / "stub-preboot"
        self.source_preboot = self.root / "source-preboot"
        for d in (self.stub_system, self.stub_recovery, self.stub_preboot, self.source_preboot):
            d.mkdir(mode=0o700)
        admin_plist = self.source_preboot / SOURCE_VGID / "var/db/AdminUserRecoveryInfo.plist"
        admin_plist.parent.mkdir(parents=True, exist_ok=True)
        admin_plist.write_bytes(
            plistlib.dumps(
                {
                    "alice": {
                        "GeneratedUID": "12345678-1234-4123-8123-1234567890AB",
                        "RealName": "Alice",
                    }
                }
            )
        )
        self._run_counter = 0

    def _fresh_dirs(self):
        self._run_counter += 1
        work = self.root / f"work-{self._run_counter}"
        out = self.root / f"out-{self._run_counter}"
        work.mkdir(mode=0o700)
        out.mkdir(mode=0o700)
        return work, out

    def _make_assets_dir(self, *, complete: bool = True) -> Path:
        assets = self.root / f"assets-{self._run_counter}-{complete}"
        assets.mkdir(mode=0o700, exist_ok=True)
        (assets / "logo.icns").write_bytes(b"icns")
        app_contents = assets / "step2/Finish Installation.app/Contents"
        (app_contents / "MacOS").mkdir(parents=True, exist_ok=True)
        (app_contents / "Resources").mkdir(parents=True, exist_ok=True)
        (app_contents / "Info.plist").write_text("<plist/>", encoding="utf-8")
        launcher = app_contents / "MacOS/step2_launcher.sh"
        launcher.write_text("#!/bin/sh\n", encoding="utf-8")
        os.chmod(launcher, 0o755)
        (assets / "step2/IAPhysicalMedia.plist").write_bytes(b"plist")
        if complete:
            (assets / "step2/step2.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        return assets

    def _build_upstream(
        self,
        *,
        device_class: str,
        collect_fn,
        encrypted_recovery: bool = False,
        include_exclave_aea: bool = False,
        restore_bundle_path: str | None = None,
        isc_present: bool = True,
        isp_setfiles=(),
        wifi_stub_cls=None,
        bt_stub_cls=None,
        parts_factory=None,
    ):
        test = self
        calls = []

        class FakeSystemInfo:
            def __init__(self):
                self.device_class = device_class
                self.boot_mode = "macOS"
                self.login_user = "alice"
                self.fetch()

            def fetch(self):
                calls.append(("sysinfo.fetch",))

        class FakeDiskUtil:
            def __init__(self):
                self.disk_parts = {
                    "disk0": {
                        "Partitions": [
                            {
                                "Content": "Apple_APFS_ISC" if isc_present else "EFI",
                                "DeviceIdentifier": "disk0s1",
                            }
                        ]
                    }
                }

            def get_info(self):
                calls.append(("dutil.get_info",))

            def find_system_disk(self):
                return "disk0"

            def get_partitions(self, disk):
                calls.append(("dutil.get_partitions", disk))
                if parts_factory is not None:
                    return parts_factory()
                return [
                    SimpleNamespace(
                        name="disk0s2",
                        free=False,
                        type="Apple_APFS",
                        uuid=SOURCE_PART_UUID,
                        container={
                            "ContainerReference": "disk3",
                            "APFSContainerUUID": "11111111-1111-4111-8111-111111111111",
                            "Volumes": [{"Roles": ["System"]}],
                        },
                        os=[],
                    ),
                    SimpleNamespace(
                        name="disk0s4",
                        free=False,
                        type="Apple_APFS",
                        uuid=PART_UUID,
                        container={
                            "ContainerReference": "disk4",
                            "APFSContainerUUID": "44444444-4444-4444-8444-444444444444",
                            "Volumes": [{"Roles": [], "CapacityInUse": 24576}],
                        },
                        os=[],
                    ),
                ]

        class FakeOSEnum:
            def __init__(self, sysinfo, dutil, disk):
                calls.append(("osenum.init", disk))

            def collect(self, parts):
                for part in parts:
                    if part.name == "disk0s2" and not getattr(part, "os", None):
                        part.os = [
                            SimpleNamespace(
                                vgid=SOURCE_VGID,
                                preboot=str(test.root / "source-preboot"),
                                recovery=str(test.root / "source-recovery"),
                            )
                        ]

        class FakeStubInstaller:
            def __init__(self, sysinfo, dutil, osinfo):
                self.sysinfo = sysinfo
                self.dutil = dutil
                self.osinfo = osinfo
                self.osi = SimpleNamespace(
                    vgid=STUB_VGID,
                    preboot_vgid=STUB_PREBOOT_VGID,
                    sys_volume="disk4s1",
                    system=str(test.stub_system),
                    preboot=str(test.stub_preboot),
                    recovery=str(test.stub_recovery),
                )
                self.pb_vgid = str(test.stub_preboot / STUB_VGID)
                res_dir = test.stub_system / "Finish Installation.app/Contents/Resources"
                res_dir.mkdir(parents=True, exist_ok=True)
                self.boot_obj_path = str(res_dir / "boot.bin")
                self.step2_sh = str(res_dir / "step2.sh")
                self.iapm_path = str(test.stub_system / ".IAPhysicalMedia")
                self.icon_path = str(test.stub_system / ".VolumeIcon.icns")
                self.bootcaches = {"bless2": {}}

            def load_ipsw(self, ipsw):
                calls.append(("stub.load_ipsw", ipsw.version, ipsw.url, os.environ.get("IPSW_BASE")))

            def prepare_volume(self, part):
                calls.append(("stub.prepare_volume", part.name))

            def check_volume(self):
                calls.append(("stub.check_volume",))

            def load_identity(self):
                calls.append(("stub.load_identity",))
                self.bootcaches = {"bless2": {}}
                if restore_bundle_path is not None:
                    self.bootcaches["bless2"]["RestoreBundlePath"] = restore_bundle_path
                return {"Info": {"DeviceClass": device_class}}

            def install_files(self, cur_os):
                calls.append(("stub.install_files", cur_os.vgid))
                self.load_identity()
                dmg = (
                    test.stub_recovery
                    / STUB_VGID
                    / "usr/standalone/firmware/arm64eBaseSystem.dmg"
                )
                dmg.parent.mkdir(parents=True, exist_ok=True)
                dmg.write_bytes(b"AEA1" + b"\x00" * 60 if encrypted_recovery else b"plain-dmg")
                restore_dir = (
                    test.stub_preboot
                    / STUB_VGID
                    / self.bootcaches["bless2"]["RestoreBundlePath"]
                )
                restore_dir.mkdir(parents=True, exist_ok=True)
                if include_exclave_aea:
                    (restore_dir / "exclave.dmg.aea").write_bytes(b"AEA1" + b"\x00" * 40)

            def collect_firmware(self, pkg):
                calls.append(("stub.collect_firmware",))
                return collect_fn(self, pkg, fake_stub)

            def collect_installer_data(self, path):
                calls.append(("stub.collect_installer_data",))
                Path(path, "stub_info.json").write_text(
                    json.dumps({"vgid": STUB_VGID}), encoding="utf-8"
                )
                Path(path, "AdminUserRecoveryInfo.plist").write_bytes(b"sensitive-admin-plist")
                if Path("all_firmware.tar.gz").is_file():
                    (Path(path) / "all_firmware.tar.gz").write_bytes(
                        Path("all_firmware.tar.gz").read_bytes()
                    )

        class FakeMultitouch:
            DEVICE_KIND_TRACKPAD = "trackpad"

            @staticmethod
            def device_key_to_kind(key):
                return "trackpad" if key.startswith("C1FD") else "unknown"

        fake_stub = SimpleNamespace(
            StubInstaller=FakeStubInstaller,
            osenum=SimpleNamespace(OSEnum=FakeOSEnum),
            subprocess=subprocess,
            AlsFWCollection=object(),
            ISPFWCollection=UpstreamISPBase,
        )
        if wifi_stub_cls is not None:
            fake_stub.WiFiFWCollection = wifi_stub_cls
            fake_stub.BluetoothFWCollection = bt_stub_cls or (lambda src: SimpleNamespace(files=lambda: []))

        fake_firmware = SimpleNamespace(
            core=SimpleNamespace(FWPackage=ReferenceFWPackage, FWFile=ReferenceFWFile),
            isp=SimpleNamespace(
                ISP_SETFILES=list(isp_setfiles),
                FWFile=ReferenceFWFile,
                ISPFWCollection=UpstreamISPBase,
            ),
            multitouch=FakeMultitouch,
        )
        if wifi_stub_cls is not None:
            fake_firmware.wifi = SimpleNamespace(WiFiFWCollection=wifi_stub_cls)

        upstream = worker.UpstreamModules(
            asahi_firmware=fake_firmware,
            diskutil=SimpleNamespace(DiskUtil=FakeDiskUtil),
            stub=fake_stub,
            system=SimpleNamespace(SystemInfo=FakeSystemInfo),
            util=SimpleNamespace(),
        )
        return upstream, calls, fake_stub, fake_firmware

    def _run_cli(self, upstream, *, work_dir=None, output_dir=None, mock_decoder=True, **req_overrides):
        if work_dir is None or output_dir is None:
            fresh_work, fresh_out = self._fresh_dirs()
            work_dir = work_dir or fresh_work
            output_dir = output_dir or fresh_out
        req_path = self.root / f"request-{self._run_counter}.json"
        res_path = self.root / f"result-{self._run_counter}.json"
        req = {
            "schema_version": 1,
            "target_partition": "disk0s4",
            "expected_partition_uuid": PART_UUID,
            "source_os_vgid": SOURCE_VGID,
            "ipsw": {
                "version": "26.6.2",
                "url": VALID_IPSW_URL,
            },
            "work_dir": str(work_dir),
            "output_dir": str(output_dir),
            **req_overrides,
        }
        req_path.write_text(json.dumps(req), encoding="utf-8")
        if mock_decoder:
            with patch.object(omarchy_apple_aea, "decoder", return_value="/private/bin/decoder"):
                rc = worker.main(["--request", str(req_path), "--result", str(res_path)], upstream=upstream)
        else:
            rc = worker.main(["--request", str(req_path), "--result", str(res_path)], upstream=upstream)
        payload = json.loads(res_path.read_text(encoding="utf-8"))
        return rc, payload, work_dir, output_dir

    def test_exact_output_contract_step2_parity_0700_0600_and_optional_asmedia(self):
        def collect_with_dups_and_asmedia(stub_ins, pkg, fake_stub):
            dup_blob = b"identical-firmware-bytes-123456"
            pkg.add_file("brcm/board-a.bin", ReferenceFWFile("brcm/board-a.bin", dup_blob))
            pkg.add_file("brcm/board-b.bin", ReferenceFWFile("brcm/board-b.bin", dup_blob))
            pkg.add_file(
                "asmedia/asm2214a-apple.bin",
                ReferenceFWFile("asmedia/asm2214a-apple.bin", b"ASM2214A" * 16),
            )
            with tarfile.open("all_firmware.tar.gz", "w:gz") as fallback:
                info = tarfile.TarInfo("fud_firmware/test.im4p")
                info.size = 4
                fallback.addfile(info, io.BytesIO(b"im4p"))

        upstream, calls, _, _ = self._build_upstream(
            device_class="j715ap",
            collect_fn=collect_with_dups_and_asmedia,
        )
        assets = self._make_assets_dir(complete=True)
        with patch.dict(
            os.environ,
            {
                "IPSW_BASE": "https://attacker.invalid/hijack",
                "OMARCHY_MACHINE_OWNER": "alice",
                "OMARCHY_INSTALLER_NAME": "Fixture Installer",
            },
        ):
            rc, result, work_dir, out_dir = self._run_cli(
                upstream, device_class="j715ap", assets_dir=str(assets)
            )
        self.assertEqual(rc, 0)
        self.assertTrue(result["ok"])
        self.assertEqual(result["stub"]["volume_group_uuid"], STUB_VGID)
        self.assertTrue(result["firmware"]["optional_asmedia_present"])
        self.assertIn("vendorfw/u-boot/asmedia/asm2214a-apple.bin", result["firmware"]["outputs"])
        self.assertIn("asahi/AdminUserRecoveryInfo.plist", result["firmware"]["installer_data_files"])

        # W2: IPSW_BASE was stripped during load_ipsw
        load_call = [c for c in calls if c[0] == "stub.load_ipsw"][0]
        self.assertIsNone(load_call[3])

        # W6: Omarchy step2.sh written with -nc (non-Neo) and mode 0755
        step2 = Path(result["stub"]["step2_sh_path"])
        step2_text = step2.read_text(encoding="utf-8")
        self.assertIn(f'VGID="{STUB_VGID}"', step2_text)
        self.assertIn('OWNER="alice"', step2_text)
        self.assertIn("bputil -nc -v", step2_text)
        self.assertNotIn("bputil -nca", step2_text)
        self.assertEqual(stat.S_IMODE(step2.stat().st_mode), 0o755)

        # N2: Staged step2 Finish Installation.app launcher preserves 0755 executable mode
        staged_launcher = work_dir / "step2/Finish Installation.app/Contents/MacOS/step2_launcher.sh"
        self.assertEqual(stat.S_IMODE(staged_launcher.stat().st_mode), 0o755)

        # W12: 0700 dirs and 0600 files (including AdminUserRecoveryInfo.plist)
        self.assertEqual(stat.S_IMODE((out_dir / "vendorfw").stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((out_dir / "asahi").stat().st_mode), 0o700)
        self.assertEqual(
            stat.S_IMODE((out_dir / "asahi/AdminUserRecoveryInfo.plist").stat().st_mode),
            0o600,
        )

        # Verify firmware.tar preserves LNKTYPE hardlink for duplicate bytes
        with tarfile.open(out_dir / "vendorfw/firmware.tar", "r:") as tf:
            members = {m.name: m for m in tf.getmembers()}
        self.assertTrue(members["brcm/board-a.bin"].isfile())
        self.assertTrue(members["brcm/board-b.bin"].islnk())
        self.assertEqual(members["brcm/board-b.bin"].linkname, "brcm/board-a.bin")

        # Verify firmware.cpio preserves nlink == 2 on both original and linked inodes
        cpio_entries, _ = worker._verify_cpio_archive(out_dir / "vendorfw/firmware.cpio")
        cpio_map = {e["name"]: e for e in cpio_entries}
        self.assertEqual(cpio_map["vendorfw/brcm/board-a.bin"]["inode"], cpio_map["vendorfw/brcm/board-b.bin"]["inode"])
        self.assertEqual(cpio_map["vendorfw/brcm/board-a.bin"]["nlink"], 2)
        self.assertEqual(cpio_map["vendorfw/brcm/board-b.bin"]["nlink"], 2)

        # W12: Reusing a non-empty output_dir fails closed (no stale cross-run files)
        rc_reuse, res_reuse, _, _ = self._run_cli(upstream, output_dir=out_dir)
        self.assertEqual(rc_reuse, 2)
        self.assertEqual(res_reuse["error"]["code"], "invalid_request")

    def test_w1_rejects_source_target_overlap_and_non_empty_target_before_mutation(self):
        # Case 1: target_partition is literally the source macOS partition
        def same_part():
            return [
                SimpleNamespace(
                    name="disk0s4",
                    free=False,
                    type="Apple_APFS",
                    uuid=PART_UUID,
                    container={"ContainerReference": "disk3", "Volumes": [{"Roles": ["System"]}]},
                    os=[SimpleNamespace(vgid=SOURCE_VGID, preboot="/p", recovery="/r")],
                )
            ]

        upstream, calls, _, _ = self._build_upstream(
            device_class="j715ap", collect_fn=lambda *a: None, parts_factory=same_part
        )
        rc, res, _, _ = self._run_cli(upstream)
        self.assertEqual(rc, 1)
        self.assertEqual(res["error"]["code"], "target_overlaps_source")
        self.assertFalse(any(c[0] == "stub.prepare_volume" for c in calls))

        # Case 2: target_partition shares APFSContainerUUID with source
        def shared_container():
            return [
                SimpleNamespace(
                    name="disk0s2",
                    free=False,
                    type="Apple_APFS",
                    uuid=SOURCE_PART_UUID,
                    container={"APFSContainerUUID": "11111111-1111-4111-8111-111111111111"},
                    os=[SimpleNamespace(vgid=SOURCE_VGID, preboot="/p", recovery="/r")],
                ),
                SimpleNamespace(
                    name="disk0s4",
                    free=False,
                    type="Apple_APFS",
                    uuid=PART_UUID,
                    container={"APFSContainerUUID": "11111111-1111-4111-8111-111111111111", "Volumes": []},
                    os=[],
                ),
            ]

        upstream2, calls2, _, _ = self._build_upstream(
            device_class="j715ap", collect_fn=lambda *a: None, parts_factory=shared_container
        )
        rc2, res2, _, _ = self._run_cli(upstream2)
        self.assertEqual(rc2, 1)
        self.assertEqual(res2["error"]["code"], "target_overlaps_source")
        self.assertFalse(any(c[0] == "stub.prepare_volume" for c in calls2))

        # Case 3: target_partition already contains role-assigned volumes (existing install)
        def existing_roles():
            return [
                SimpleNamespace(
                    name="disk0s2",
                    free=False,
                    type="Apple_APFS",
                    uuid=SOURCE_PART_UUID,
                    container={"ContainerReference": "disk3"},
                    os=[SimpleNamespace(vgid=SOURCE_VGID, preboot="/p", recovery="/r")],
                ),
                SimpleNamespace(
                    name="disk0s4",
                    free=False,
                    type="Apple_APFS",
                    uuid=PART_UUID,
                    container={"ContainerReference": "disk4", "Volumes": [{"Roles": ["System"]}]},
                    os=[],
                ),
            ]

        upstream3, calls3, _, _ = self._build_upstream(
            device_class="j715ap", collect_fn=lambda *a: None, parts_factory=existing_roles
        )
        rc3, res3, _, _ = self._run_cli(upstream3)
        self.assertEqual(rc3, 1)
        self.assertEqual(res3["error"]["code"], "target_partition_not_empty")
        self.assertFalse(any(c[0] == "stub.prepare_volume" for c in calls3))

    def test_w2_w4_w7_pre_mutation_guards_decoder_assets_restore_bundle_and_cleanup(self):
        # W7: Missing decoder fails BEFORE prepare_volume
        upstream, calls, _, _ = self._build_upstream(device_class="j715ap", collect_fn=lambda *a: None)
        with patch.object(
            omarchy_apple_aea,
            "decoder",
            side_effect=omarchy_apple_aea.AppleInputError("no signed decoder"),
        ):
            rc, res, _, _ = self._run_cli(upstream, mock_decoder=False)
        self.assertEqual(rc, 1)
        self.assertEqual(res["error"]["code"], "decoder_admission_failed")
        self.assertFalse(any(c[0] == "stub.prepare_volume" for c in calls))

        # W4: Incomplete assets_dir fails BEFORE prepare_volume
        bad_assets = self._make_assets_dir(complete=False)
        upstream2, calls2, _, _ = self._build_upstream(device_class="j715ap", collect_fn=lambda *a: None)
        rc2, res2, _, _ = self._run_cli(upstream2, assets_dir=str(bad_assets))
        self.assertEqual(rc2, 1)
        self.assertEqual(res2["error"]["code"], "missing_assets")
        self.assertFalse(any(c[0] == "stub.prepare_volume" for c in calls2))

        # W4: Pre-existing logo.icns in work_dir fails BEFORE prepare_volume
        dirty_work, fresh_out = self._fresh_dirs()
        (dirty_work / "logo.icns").write_bytes(b"attacker-logo")
        rc3, res3, _, _ = self._run_cli(upstream2, work_dir=dirty_work, output_dir=fresh_out)
        self.assertEqual(rc3, 2)
        self.assertIn("empty", res3["error"]["message"])
        self.assertFalse(any(c[0] == "stub.prepare_volume" for c in calls2))

        # W2: Escaping RestoreBundlePath is rejected
        upstream_esc, _, _, _ = self._build_upstream(
            device_class="j715ap",
            collect_fn=lambda *a: None,
            restore_bundle_path="../../etc",
        )
        rc4, res4, _, _ = self._run_cli(upstream_esc)
        self.assertEqual(rc4, 1)
        self.assertEqual(res4["error"]["code"], "unsafe_restore_bundle")

        # W7: Bad UDIF trailer during encrypted install_files cleans up ALL decrypted temp files
        upstream_aea, _, _, _ = self._build_upstream(
            device_class="j715ap",
            collect_fn=lambda *a: None,
            encrypted_recovery=True,
        )
        with patch.object(
            omarchy_apple_aea,
            "decrypt",
            side_effect=lambda src, dst: Path(dst).write_bytes(b"not-a-udif" * 100),
        ):
            rc5, res5, work5, _ = self._run_cli(upstream_aea)
        self.assertEqual(rc5, 1)
        self.assertEqual(res5["error"]["code"], "invalid_recovery_image")
        self.assertEqual(list(work5.glob("*decrypted*")), [])

    def test_w7_mount_ownership_and_detach_failure_handling(self):
        runs = []
        mounted_state = {"attached": False}

        def run_ok(command, **kwargs):
            runs.append(command)
            if command[:2] == ["hdiutil", "attach"]:
                Path("recovery").mkdir(exist_ok=True)
                mounted_state["attached"] = True
            elif command[:2] == ["hdiutil", "detach"]:
                mounted_state["attached"] = False
            return subprocess.CompletedProcess(command, 0)

        def run_detach_fail(command, **kwargs):
            runs.append(command)
            if command[:2] == ["hdiutil", "attach"]:
                Path("recovery").mkdir(exist_ok=True)
                mounted_state["attached"] = True
            if command[:2] == ["hdiutil", "detach"]:
                return subprocess.CompletedProcess(command, 1)
            return subprocess.CompletedProcess(command, 0)

        recovery_dir = self.root / "rec-direct"
        dmg = recovery_dir / STUB_VGID / "usr/standalone/firmware/arm64eBaseSystem.dmg"
        dmg.parent.mkdir(parents=True)
        dmg.write_bytes(b"AEA1" + b"\x00" * 60)

        mode = {"step": "ok"}

        class MinimalStub:
            def __init__(self, sysinfo, dutil, osinfo):
                self.sysinfo = sysinfo
                self.dutil = dutil
                self.osinfo = osinfo
                self.osi = SimpleNamespace(recovery=str(recovery_dir), vgid=STUB_VGID)
                self.bootcaches = {"bless2": {}}

            def load_identity(self):
                return {}

            def install_files(self, cur_os):
                pass

            def collect_firmware(self, pkg):
                if mode["step"] == "fail_before_attach":
                    raise OSError(1, "pre-attach failure")
                fake_stub.subprocess.run(
                    ["hdiutil", "attach", "-quiet", "-readonly", "-mountpoint", "recovery", str(dmg)],
                    check=True,
                )
                if mode["step"] == "fail_after_attach":
                    raise OSError(1, "mid-collect failure")
                fake_stub.subprocess.run(["hdiutil", "detach", "-quiet", "recovery"])

        fake_stub = SimpleNamespace(
            StubInstaller=MinimalStub,
            subprocess=SimpleNamespace(run=run_ok),
        )
        upstream = worker.UpstreamModules(
            asahi_firmware=SimpleNamespace(core=SimpleNamespace(FWFile=ReferenceFWFile)),
            diskutil=SimpleNamespace(),
            stub=fake_stub,
            system=SimpleNamespace(),
            util=SimpleNamespace(),
        )
        work, _ = self._fresh_dirs()
        old_cwd = os.getcwd()
        os.chdir(work)
        orig_lstat = os.lstat
        mountpoint = os.path.abspath("recovery")
        parent_real_dev = orig_lstat(str(work)).st_dev
        fake_mount_dev = parent_real_dev + 77

        def fake_lstat(path, *args, **kwargs):
            st = orig_lstat(path, *args, **kwargs)
            if not kwargs and os.path.abspath(str(path)) == mountpoint and mounted_state["attached"]:
                return SimpleNamespace(st_mode=st.st_mode, st_dev=fake_mount_dev, st_ino=st.st_ino)
            return st

        try:
            inst = worker.wrap_stub_installer(
                SimpleNamespace(device_class="j715ap"),
                SimpleNamespace(),
                SimpleNamespace(),
                upstream=upstream,
            )
            with (
                patch.object(os, "lstat", side_effect=fake_lstat),
                patch.object(
                    omarchy_apple_aea,
                    "decrypt",
                    side_effect=lambda src, dst: Path(dst).write_bytes(b"plain-dmg"),
                ),
            ):
                # Standalone encrypted collect_firmware cleans up temp decrypted file
                inst.collect_firmware(SimpleNamespace(manifest=[]))
                self.assertEqual(list(work.glob("*decrypted*")), [])
                self.assertNotEqual(runs[0][6], str(dmg))

                # Failure BEFORE attach must NOT detach an unowned mountpoint
                mode["step"] = "fail_before_attach"
                detaches = []
                with patch.object(
                    worker.subprocess,
                    "run",
                    side_effect=lambda cmd, **kw: detaches.append(cmd) or subprocess.CompletedProcess(cmd, 0),
                ):
                    with self.assertRaisesRegex(OSError, "pre-attach"):
                        inst.collect_firmware(SimpleNamespace(manifest=[]))
                self.assertEqual(detaches, [])

                # Failure AFTER attach MUST detach our owned mountpoint (verified by st_dev)
                mode["step"] = "fail_after_attach"
                with patch.object(
                    worker.subprocess,
                    "run",
                    side_effect=lambda cmd, **kw: detaches.append(cmd) or subprocess.CompletedProcess(cmd, 0),
                ):
                    with self.assertRaisesRegex(OSError, "mid-collect"):
                        inst.collect_firmware(SimpleNamespace(manifest=[]))
                self.assertEqual(detaches, [["hdiutil", "detach", "-quiet", mountpoint]])

                # Non-zero hdiutil detach in normal flow must fail closed
                mode["step"] = "ok"
                mounted_state["attached"] = False
                fake_stub.subprocess = SimpleNamespace(run=run_detach_fail)
                with (
                    patch.object(
                        worker.subprocess,
                        "run",
                        return_value=subprocess.CompletedProcess(["hdiutil"], 0),
                    ),
                    self.assertRaises(worker.StubWorkerError) as ctx,
                ):
                    inst.collect_firmware(SimpleNamespace(manifest=[]))
                self.assertEqual(ctx.exception.code, "ramdisk_detach_failed")
        finally:
            os.chdir(old_cwd)

    def test_w11_rejects_corrupted_tar_cpio_and_manifest_mismatch(self):
        # CPIO signed hex field / inconsistent per-inode nlink rejected
        tmp = self.root / "cpio-checks"
        tmp.mkdir(mode=0o700)
        pkg = ReferenceFWPackage(str(tmp))
        pkg.add_file("a.bin", ReferenceFWFile("a.bin", b"same"))
        pkg.add_file("b.bin", ReferenceFWFile("b.bin", b"same"))
        pkg.close()

        # Tamper CPIO nlink of second link entry from 2 back to 1
        cpio_data = bytearray((tmp / "firmware.cpio").read_bytes())
        second_magic = cpio_data.rfind(b"070701", 0, cpio_data.rfind(b"TRAILER!!!") - 10)
        # Find the entry for vendorfw/b.bin specifically
        b_idx = cpio_data.index(b"vendorfw/b.bin")
        hdr_start = cpio_data.rfind(b"070701", 0, b_idx)
        nlink_off = hdr_start + 6 + 4 * 8
        self.assertEqual(cpio_data[nlink_off : nlink_off + 8], b"00000002")
        cpio_data[nlink_off : nlink_off + 8] = b"00000001"
        with self.assertRaisesRegex(worker.StubWorkerError, "inconsistent CPIO nlink"):
            worker._parse_cpio_entries(bytes(cpio_data))

        # Signed hex field rejected
        signed_cpio = bytearray((tmp / "firmware.cpio").read_bytes())
        signed_cpio[6 : 14] = b"-0000001"
        with self.assertRaisesRegex(worker.StubWorkerError, "unsigned CPIO hex"):
            worker._parse_cpio_entries(bytes(signed_cpio))

        # TAR hardlink to nonexistent target rejected
        bad_tar = tmp / "bad-link.tar"
        with tarfile.open(bad_tar, "w") as tf:
            ti = tarfile.TarInfo("orphan-link.bin")
            ti.type = tarfile.LNKTYPE
            ti.linkname = "missing.bin"
            tf.addfile(ti)
        with self.assertRaisesRegex(worker.StubWorkerError, "absent regular entry"):
            worker._verify_firmware_tar(bad_tar)

        # Empty fallback tar.gz rejected
        empty_gz = tmp / "empty.tar.gz"
        with tarfile.open(empty_gz, "w:gz"):
            pass
        with self.assertRaisesRegex(worker.StubWorkerError, "is empty"):
            worker._verify_fallback_tar_gz(empty_gz)

        # Cross-check catches manifest vs tar discrepancy
        tar_inv = worker._verify_firmware_tar(tmp / "firmware.tar")
        cpio_entries, cpio_manifest = worker._verify_cpio_archive(tmp / "firmware.cpio")
        manifest_bytes, manifest_entries = worker._parse_manifest(tmp / "manifest.txt")
        worker._cross_check_firmware_archives(
            manifest_bytes, manifest_entries, tar_inv, cpio_entries, cpio_manifest
        )
        tampered = {**manifest_entries, "a.bin": ("FILE", "0" * 64)}
        with self.assertRaisesRegex(worker.StubWorkerError, "does not match"):
            worker._cross_check_firmware_archives(
                manifest_bytes, tampered, tar_inv, cpio_entries, cpio_manifest
            )

    def test_j715_generalized_camera_isp_and_libexec_tar_rewrite_without_neo_als(self):
        legacy = omarchy_isp.SetFile(0x248, 0x18200103, "1820_01XX", 0x442C)
        extracted = []

        def collect_j715(stub_ins, pkg, fake_stub):
            Path("fud_firmware").mkdir(exist_ok=True)
            Path("fud_firmware/fud.bin").write_bytes(b"fud")
            Path("recovery/usr/share/firmware").mkdir(parents=True, exist_ok=True)
            Path("recovery/usr/share/firmware/wifi.bin").write_bytes(b"wifi")
            Path("recovery/usr/libexec").mkdir(parents=True, exist_ok=True)
            Path("recovery/usr/libexec/appleh16camerad").write_bytes(
                _isp_blob(omarchy_isp.IMX958_2224, 0x24)
                + _isp_blob(omarchy_isp.IMX958_2226, 0x26)
            )
            isp_files = fake_stub.ISPFWCollection("recovery/usr/sbin/").files()
            extracted.extend(isp_files)
            pkg.add_files(isp_files)
            fake_stub.subprocess.run(
                [
                    "tar",
                    "czf",
                    "all_firmware.tar.gz",
                    "fud_firmware",
                    "-C",
                    "recovery/usr/share",
                    "firmware",
                    "-C",
                    "../../usr/sbin",
                    "appleh13camerad",
                ],
                check=True,
            )

        upstream, _, _, _ = self._build_upstream(
            device_class="j715ap",
            collect_fn=collect_j715,
            isp_setfiles=[legacy],
        )
        with patch.object(
            omarchy_als,
            "read_lsci",
            side_effect=AssertionError("non-Neo board must never read Neo LSCI"),
        ):
            rc, result, _, out_dir = self._run_cli(upstream, device_class="j715ap")

        self.assertEqual(rc, 0)
        self.assertTrue(result["ok"])
        self.assertEqual(
            {name for name, _ in extracted},
            {"apple/isp_2224_01XX.dat", "apple/isp_2226_02XX.dat"},
        )
        with tarfile.open(out_dir / "asahi/all_firmware.tar.gz", "r:gz") as archive:
            names = archive.getnames()
        self.assertEqual(names.count("appleh16camerad"), 1)
        self.assertEqual(names.count("appleh13camerad"), 0)

    def test_neo_step2_nca_and_optional_vs_required_radio_and_touch_id(self):
        s1921 = omarchy_isp.SetFile(0x558, 0x19210106, "1921_01XX", 0xAD40)
        s1922 = omarchy_isp.SetFile(0x558, 0x19220201, "1922_02XX", 0xAD40)

        def collect_neo(stub_ins, pkg, fake_stub):
            self.assertEqual(
                upstream.asahi_firmware.multitouch.device_key_to_kind("C1FE0,0"),
                "trackpad",
            )
            Path("fud_firmware").mkdir(exist_ok=True)
            Path("fud_firmware/fud.bin").write_bytes(b"fud")
            Path("recovery/usr/libexec").mkdir(parents=True, exist_ok=True)
            Path("recovery/usr/libexec/appleh16camerad").write_bytes(
                _isp_blob(s1921, 1)
                + _isp_blob(s1922, 2)
                + _isp_blob(omarchy_isp.IMX558_1925, 3)
            )
            pkg.add_files(fake_stub.ISPFWCollection("recovery/usr/sbin/").files())
            pkg.add_files(fake_stub.AlsFWCollection().files())
            pkg.add_file("apple/tpmtfw-j700.bin", ReferenceFWFile("apple/tpmtfw-j700.bin", b"tp"))
            fake_stub.subprocess.run(
                ["tar", "czf", "all_firmware.tar.gz", "fud_firmware"],
                check=True,
            )

        upstream, _, _, _ = self._build_upstream(
            device_class="j700ap",
            collect_fn=collect_neo,
            isp_setfiles=[s1921, s1922],
        )

        # Optional radio + optional touch-id fail -> succeeds with warnings, step2 has -nca + disclosure
        with (
            patch.object(omarchy_als, "read_lsci", return_value=b"raw-lsci"),
            patch.object(omarchy_als, "calibration", return_value=b"cal-80b"),
            patch.object(
                omarchy_apple_aea,
                "neo_radio_root",
                side_effect=omarchy_apple_aea.AppleInputError("offline"),
            ),
            patch.object(omarchy_mesa, "has_builtin_sensor", return_value=True),
            patch.object(omarchy_mesa, "collect", side_effect=omarchy_mesa.MesaError("no cal")),
            patch.object(
                omarchy_mesa,
                "factory_root_key",
                side_effect=AssertionError("must never collect device-private root key"),
            ),
        ):
            rc, result, _, out_dir = self._run_cli(
                upstream, device_class="j700ap", required_neo_peripherals=[]
            )
        self.assertEqual(rc, 0)
        self.assertTrue(result["ok"])
        step2_text = Path(result["stub"]["step2_sh_path"]).read_text(encoding="utf-8")
        self.assertIn("bputil -nca -v", step2_text)
        self.assertIn("Custom Aura boot arguments", step2_text)
        warning_codes = {w["code"] for w in result["warnings"]}
        self.assertIn("neo_radio_optional_unavailable", warning_codes)
        self.assertIn("neo_touch_id_optional_unavailable", warning_codes)
        with tarfile.open(out_dir / "asahi/all_firmware.tar.gz", "r:gz") as archive:
            names = archive.getnames()
        self.assertEqual(names.count("appleh16camerad"), 1)
        self.assertEqual(names.count("j700-exbright-LSCI.bin"), 1)

        # Required radio fails closed
        with (
            patch.object(omarchy_als, "read_lsci", return_value=b"raw-lsci"),
            patch.object(omarchy_als, "calibration", return_value=b"cal-80b"),
            patch.object(
                omarchy_apple_aea,
                "neo_radio_root",
                side_effect=omarchy_apple_aea.AppleInputError("offline"),
            ),
        ):
            rc, result, _, _ = self._run_cli(
                upstream, device_class="j700ap", required_neo_peripherals=["radio"]
            )
        self.assertEqual(rc, 1)
        self.assertEqual(result["error"]["code"], "neo_radio_firmware_failed")

        # Required touch-id fails closed when sensor present, skips when absent
        with (
            patch.object(omarchy_als, "read_lsci", return_value=b"raw-lsci"),
            patch.object(omarchy_als, "calibration", return_value=b"cal-80b"),
            patch.object(
                omarchy_apple_aea,
                "neo_radio_root",
                side_effect=omarchy_apple_aea.AppleInputError("offline"),
            ),
            patch.object(omarchy_mesa, "has_builtin_sensor", return_value=True),
            patch.object(omarchy_mesa, "collect", side_effect=omarchy_mesa.MesaError("missing")),
        ):
            rc, result, _, _ = self._run_cli(
                upstream, device_class="j700ap", required_neo_peripherals=["touch-id"]
            )
        self.assertEqual(rc, 1)
        self.assertEqual(result["error"]["code"], "neo_touch_id_failed")

        with (
            patch.object(omarchy_als, "read_lsci", return_value=b"raw-lsci"),
            patch.object(omarchy_als, "calibration", return_value=b"cal-80b"),
            patch.object(
                omarchy_apple_aea,
                "neo_radio_root",
                side_effect=omarchy_apple_aea.AppleInputError("offline"),
            ),
            patch.object(omarchy_mesa, "has_builtin_sensor", return_value=False),
        ):
            rc, result, _, _ = self._run_cli(
                upstream, device_class="j700ap", required_neo_peripherals=["touch-id"]
            )
        self.assertEqual(rc, 0)
        self.assertTrue(result["ok"])

    def test_non_neo_wifi_failure_fails_closed(self):
        class FakeWiFi:
            EXTMAP = {}

            def __init__(self, source_path):
                self._files = []

            def files(self):
                return self._files

        def collect_wifi_fail(stub_ins, pkg, fake_stub):
            fake_stub.WiFiFWCollection("recovery/usr/share/firmware/wifi/")
            pkg.add_file("brcm/x.bin", ReferenceFWFile("brcm/x.bin", b"x"))
            with tarfile.open("all_firmware.tar.gz", "w:gz") as fallback:
                info = tarfile.TarInfo("fud_firmware/x")
                info.size = 1
                fallback.addfile(info, io.BytesIO(b"x"))

        upstream, _, _, _ = self._build_upstream(
            device_class="j715ap",
            collect_fn=collect_wifi_fail,
            wifi_stub_cls=FakeWiFi,
        )
        with patch.object(omarchy_wifi, "collectors") as mock_collectors:
            radios = SimpleNamespace(
                require=lambda: (_ for _ in ()).throw(omarchy_wifi.WiFiError("missing C2 board"))
            )
            mock_collectors.return_value.__enter__.return_value = radios
            rc, result, _, _ = self._run_cli(upstream, device_class="j715ap")
        self.assertEqual(rc, 1)
        self.assertEqual(result["error"]["code"], "wifi_firmware_failed")
        self.assertIn("missing C2 board", result["error"]["message"])

    def test_fus_console_user_parsing_prefers_active_top_level_name(self):
        scutil_out = b"""<dictionary> {
  Name : alice
  SessionInfo : <array> {
    0 : <dictionary> {
      kCGSSessionOnConsoleKey : TRUE
      kCGSSessionUserNameKey : alice
    }
    1 : <dictionary> {
      kCGSSessionOnConsoleKey : FALSE
      kCGSSessionUserNameKey : bob
    }
  }
}
"""
        self.assertEqual(worker.parse_console_user(scutil_out), "alice")

    def test_b1_success_result_write_failure_exits_nonzero(self):
        def collect_min(stub_ins, pkg, fake_stub):
            pkg.add_file("brcm/x.bin", ReferenceFWFile("brcm/x.bin", b"ok"))
            with tarfile.open("all_firmware.tar.gz", "w:gz") as fallback:
                info = tarfile.TarInfo("fud_firmware/x")
                info.size = 2
                fallback.addfile(info, io.BytesIO(b"ok"))

        upstream, _, _, _ = self._build_upstream(device_class="j715ap", collect_fn=collect_min)
        work_dir, out_dir = self._fresh_dirs()
        req_path = self.root / "b1-req.json"
        res_path = self.root / "b1-res.json"
        res_path.write_text("prior-result-preserved", encoding="utf-8")
        req_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "target_partition": "disk0s4",
                    "expected_partition_uuid": PART_UUID,
                    "source_os_vgid": SOURCE_VGID,
                    "ipsw": {"version": "26.6.2", "url": VALID_IPSW_URL},
                    "work_dir": str(work_dir),
                    "output_dir": str(out_dir),
                }
            ),
            encoding="utf-8",
        )
        orig_atomic_write = worker._atomic_write_at

        def fail_on_result(dir_fd, name, data, *, mode=0o600):
            if name == res_path.name:
                raise OSError(errno.ENOSPC, "disk full")
            return orig_atomic_write(dir_fd, name, data, mode=mode)

        err_buf = io.StringIO()
        with (
            patch.object(omarchy_apple_aea, "decoder", return_value="/private/bin/decoder"),
            patch.object(worker, "_atomic_write_at", side_effect=fail_on_result),
            patch.object(sys, "stderr", err_buf),
        ):
            rc = worker.main(["--request", str(req_path), "--result", str(res_path)], upstream=upstream)
        self.assertEqual(rc, 1)
        self.assertIn("result_write_failed", err_buf.getvalue())
        # B5: Pre-replace failure rolls back output_dir WITHOUT deleting pre-existing result file
        self.assertEqual(list(out_dir.iterdir()), [])
        self.assertEqual(res_path.read_text(encoding="utf-8"), "prior-result-preserved")

        # B5: Post-replace os.fsync(result_dir_fd) failure must unlink the already-renamed ok:true JSON
        # FIRST, then roll back output_dir so exit 1 never leaves ok:true beside rolled-back firmware.
        work2, out2 = self._fresh_dirs()
        res_dir2 = self.root / "b5-res-dir"
        res_dir2.mkdir(mode=0o700)
        res_path2 = res_dir2 / "res.json"
        req_path2 = self.root / "b5-req2.json"
        req_path2.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "target_partition": "disk0s4",
                    "expected_partition_uuid": PART_UUID,
                    "source_os_vgid": SOURCE_VGID,
                    "ipsw": {"version": "26.6.2", "url": VALID_IPSW_URL},
                    "work_dir": str(work2),
                    "output_dir": str(out2),
                }
            ),
            encoding="utf-8",
        )
        orig_fsync = os.fsync
        res_dir_stat = os.lstat(res_dir2)
        tripped = {"once": False}
        rollback_order: list[str] = []
        orig_rb_res = worker._rollback_published_result
        orig_rb_out = worker._rollback_published_outputs

        def fail_result_dir_fsync_once(fd):
            st = os.fstat(fd)
            if (
                not tripped["once"]
                and st.st_dev == res_dir_stat.st_dev
                and st.st_ino == res_dir_stat.st_ino
            ):
                tripped["once"] = True
                raise OSError(errno.EIO, "post-replace dir fsync failed")
            return orig_fsync(fd)

        upstream2, _, _, _ = self._build_upstream(device_class="j715ap", collect_fn=collect_min)
        with (
            patch.object(omarchy_apple_aea, "decoder", return_value="/private/bin/decoder"),
            patch.object(os, "fsync", side_effect=fail_result_dir_fsync_once),
            patch.object(
                worker,
                "_rollback_published_result",
                side_effect=lambda *a: rollback_order.append("result") or orig_rb_res(*a),
            ),
            patch.object(
                worker,
                "_rollback_published_outputs",
                side_effect=lambda *a: rollback_order.append("outputs") or orig_rb_out(*a),
            ),
        ):
            rc2 = worker.main(["--request", str(req_path2), "--result", str(res_path2)], upstream=upstream2)
        self.assertEqual(rc2, 1)
        self.assertTrue(tripped["once"])
        self.assertEqual(rollback_order, ["result", "outputs"])
        self.assertEqual(list(out2.iterdir()), [])
        self.assertFalse(res_path2.exists())

        # B5: If removing the already-replaced "ok": true result fails, skip firmware rollback
        # so an unsuccessful run never leaves "ok": true on disk alongside deleted firmware.
        work3, out3 = self._fresh_dirs()
        res_dir3 = self.root / "b5-res-dir-3"
        res_dir3.mkdir(mode=0o700)
        res_path3 = res_dir3 / "res.json"
        req_path3 = self.root / "b5-req3.json"
        req_path3.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "target_partition": "disk0s4",
                    "expected_partition_uuid": PART_UUID,
                    "source_os_vgid": SOURCE_VGID,
                    "ipsw": {"version": "26.6.2", "url": VALID_IPSW_URL},
                    "work_dir": str(work3),
                    "output_dir": str(out3),
                }
            ),
            encoding="utf-8",
        )
        res_dir3_stat = os.lstat(res_dir3)
        tripped3 = {"once": False}
        orig_unlink = os.unlink

        def fail_res3_fsync(fd):
            st = os.fstat(fd)
            if (
                not tripped3["once"]
                and st.st_dev == res_dir3_stat.st_dev
                and st.st_ino == res_dir3_stat.st_ino
            ):
                tripped3["once"] = True
                raise OSError(errno.EIO, "post-replace dir fsync failed")
            return orig_fsync(fd)

        def fail_res3_unlink(path, *, dir_fd=None):
            if path == res_path3.name and dir_fd is not None:
                raise OSError(errno.EPERM, "unlink denied")
            return orig_unlink(path, dir_fd=dir_fd) if dir_fd is not None else orig_unlink(path)

        upstream3, _, _, _ = self._build_upstream(device_class="j715ap", collect_fn=collect_min)
        err_buf3 = io.StringIO()
        with (
            patch.object(omarchy_apple_aea, "decoder", return_value="/private/bin/decoder"),
            patch.object(os, "fsync", side_effect=fail_res3_fsync),
            patch.object(os, "unlink", side_effect=fail_res3_unlink),
            patch.object(sys, "stderr", err_buf3),
        ):
            rc3 = worker.main(["--request", str(req_path3), "--result", str(res_path3)], upstream=upstream3)
        self.assertEqual(rc3, 1)
        self.assertIn("rollback failed", err_buf3.getvalue())
        self.assertTrue((out3 / "vendorfw/firmware.tar").is_file())
        self.assertTrue(res_path3.is_file())

    def test_b2_rejects_recovery_only_source_and_populated_or_mismatched_target(self):
        # Case 1: Recovery-only source OS with preboot=None fails BEFORE prepare_volume
        def recovery_only_source():
            return [
                SimpleNamespace(
                    name="disk0s2",
                    free=False,
                    type="Apple_APFS",
                    uuid=SOURCE_PART_UUID,
                    container={"ContainerReference": "disk3", "Volumes": [{"Roles": ["Recovery"]}]},
                    os=[SimpleNamespace(vgid=SOURCE_VGID, preboot=None, recovery="/r")],
                ),
                SimpleNamespace(
                    name="disk0s4",
                    free=False,
                    type="Apple_APFS",
                    uuid=PART_UUID,
                    container={"ContainerReference": "disk4", "Volumes": [{"Roles": [], "CapacityInUse": 24576}]},
                    os=[],
                ),
            ]

        upstream1, calls1, _, _ = self._build_upstream(
            device_class="j715ap", collect_fn=lambda *a: None, parts_factory=recovery_only_source
        )
        rc1, res1, _, _ = self._run_cli(upstream1)
        self.assertEqual(rc1, 1)
        self.assertEqual(res1["error"]["code"], "source_os_invalid")
        self.assertFalse(any(c[0] == "stub.prepare_volume" for c in calls1))

        # Case 2: Populated roleless target volume (existing user file in MountPoint or high CapacityInUse)
        populated_mount = self.root / "populated-target-vol"
        populated_mount.mkdir(mode=0o700)
        (populated_mount / "Users").mkdir()

        def populated_target():
            return [
                SimpleNamespace(
                    name="disk0s2",
                    free=False,
                    type="Apple_APFS",
                    uuid=SOURCE_PART_UUID,
                    container={"ContainerReference": "disk3", "Volumes": [{"Roles": ["System"]}]},
                    os=[],
                ),
                SimpleNamespace(
                    name="disk0s4",
                    free=False,
                    type="Apple_APFS",
                    uuid=PART_UUID,
                    offset=1024,
                    size=2_500_000_000,
                    container={
                        "ContainerReference": "disk4",
                        "Volumes": [{"Roles": [], "CapacityInUse": 24576, "MountPoint": str(populated_mount)}],
                    },
                    os=[],
                ),
            ]

        upstream2, calls2, _, _ = self._build_upstream(
            device_class="j715ap", collect_fn=lambda *a: None, parts_factory=populated_target
        )
        rc2, res2, _, _ = self._run_cli(upstream2)
        self.assertEqual(rc2, 1)
        self.assertEqual(res2["error"]["code"], "target_partition_not_empty")
        self.assertFalse(any(c[0] == "stub.prepare_volume" for c in calls2))

        # Case 3: High CapacityInUse on unmounted roleless target volume fails closed
        def high_used_target():
            return [
                SimpleNamespace(
                    name="disk0s2",
                    free=False,
                    type="Apple_APFS",
                    uuid=SOURCE_PART_UUID,
                    container={"ContainerReference": "disk3", "Volumes": [{"Roles": ["System"]}]},
                    os=[],
                ),
                SimpleNamespace(
                    name="disk0s4",
                    free=False,
                    type="Apple_APFS",
                    uuid=PART_UUID,
                    offset=4096,
                    size=2_500_000_000,
                    container={
                        "ContainerReference": "disk4",
                        "Volumes": [{"Roles": [], "CapacityInUse": 500_000_000}],
                    },
                    os=[],
                ),
            ]

        upstream3, calls3, _, _ = self._build_upstream(
            device_class="j715ap", collect_fn=lambda *a: None, parts_factory=high_used_target
        )
        rc3, res3, _, _ = self._run_cli(upstream3)
        self.assertEqual(rc3, 1)
        self.assertEqual(res3["error"]["code"], "target_partition_not_empty")
        self.assertFalse(any(c[0] == "stub.prepare_volume" for c in calls3))

        # Case 4: expected_offset_bytes mismatch fails BEFORE prepare_volume
        def geom_target():
            return [
                SimpleNamespace(
                    name="disk0s2",
                    free=False,
                    type="Apple_APFS",
                    uuid=SOURCE_PART_UUID,
                    container={"ContainerReference": "disk3", "Volumes": [{"Roles": ["System"]}]},
                    os=[],
                ),
                SimpleNamespace(
                    name="disk0s4",
                    free=False,
                    type="Apple_APFS",
                    uuid=PART_UUID,
                    offset=8192,
                    size=2_500_000_000,
                    container={"ContainerReference": "disk4", "Volumes": [{"Roles": [], "CapacityInUse": 24576}]},
                    os=[],
                ),
            ]

        upstream4, calls4, _, _ = self._build_upstream(
            device_class="j715ap", collect_fn=lambda *a: None, parts_factory=geom_target
        )
        rc4, res4, _, _ = self._run_cli(upstream4, expected_offset_bytes=4096)
        self.assertEqual(rc4, 1)
        self.assertEqual(res4["error"]["code"], "target_partition_geometry_mismatch")
        self.assertFalse(any(c[0] == "stub.prepare_volume" for c in calls4))

        # Case 5 (B2): Missing CapacityInUse on roleless target volume fails closed (unknown usage)
        def unknown_usage_target():
            return [
                SimpleNamespace(
                    name="disk0s2",
                    free=False,
                    type="Apple_APFS",
                    uuid=SOURCE_PART_UUID,
                    container={"ContainerReference": "disk3", "Volumes": [{"Roles": ["System"]}]},
                    os=[],
                ),
                SimpleNamespace(
                    name="disk0s4",
                    free=False,
                    type="Apple_APFS",
                    uuid=PART_UUID,
                    container={"ContainerReference": "disk4", "Volumes": [{"Roles": []}]},
                    os=[],
                ),
            ]

        upstream5, calls5, _, _ = self._build_upstream(
            device_class="j715ap", collect_fn=lambda *a: None, parts_factory=unknown_usage_target
        )
        rc5, res5, _, _ = self._run_cli(upstream5)
        self.assertEqual(rc5, 1)
        self.assertEqual(res5["error"]["code"], "target_partition_not_empty")
        self.assertFalse(any(c[0] == "stub.prepare_volume" for c in calls5))

        # Case 6 (B2): Source AdminUserRecoveryInfo.plist missing GeneratedUID/RealName fails BEFORE mutation
        admin_plist = self.source_preboot / SOURCE_VGID / "var/db/AdminUserRecoveryInfo.plist"
        saved_plist = admin_plist.read_bytes()
        try:
            admin_plist.write_bytes(plistlib.dumps({"alice": {"GeneratedUID": ""}}))
            upstream6, calls6, _, _ = self._build_upstream(
                device_class="j715ap", collect_fn=lambda *a: None
            )
            rc6, res6, _, _ = self._run_cli(upstream6)
            self.assertEqual(rc6, 1)
            self.assertEqual(res6["error"]["code"], "source_os_invalid")
            self.assertFalse(any(c[0] == "stub.prepare_volume" for c in calls6))
        finally:
            admin_plist.write_bytes(saved_plist)

    def test_b3_local_ipsw_staged_to_private_work_dir_and_urlcache_redirects_confined(self):
        ipsw_box = self.root / "pinned-local-ipsw"
        ipsw_box.mkdir(mode=0o700)
        local_ipsw = ipsw_box / "UniversalMac_26.6.2.ipsw"
        local_ipsw.write_bytes(b"verified-ipsw-payload")
        os.chmod(local_ipsw, 0o600)
        expected_sha = hashlib.sha256(b"verified-ipsw-payload").hexdigest()

        def collect_ok(stub_ins, pkg, fake_stub):
            pkg.add_file("brcm/x.bin", ReferenceFWFile("brcm/x.bin", b"ok"))
            with tarfile.open("all_firmware.tar.gz", "w:gz") as fallback:
                info = tarfile.TarInfo("fud_firmware/x")
                info.size = 2
                fallback.addfile(info, io.BytesIO(b"ok"))

        upstream, calls, _, _ = self._build_upstream(device_class="j715ap", collect_fn=collect_ok)
        rc, res, work_dir, _ = self._run_cli(
            upstream,
            ipsw={"version": "26.6.2", "url": str(local_ipsw), "sha256": expected_sha},
        )
        self.assertEqual(rc, 0)
        self.assertTrue(res["ok"])
        load_call = [c for c in calls if c[0] == "stub.load_ipsw"][0]
        # load_ipsw receives the staged copy inside work_dir, NOT the external path (no TOCTOU!)
        staged_path = Path(load_call[2])
        self.assertTrue(staged_path.is_relative_to(work_dir.resolve()))
        self.assertTrue(load_call[2].endswith(".ipsw"))
        self.assertEqual(staged_path.read_bytes(), b"verified-ipsw-payload")

        # B3: _confined_urlcache allows Apple CDN HTTPS redirect and blocks evil / HTTP redirects
        class FakeResponse:
            def __init__(self, headers, status=200):
                self._headers = headers
                self.status = status

            def read(self):
                return b""

            def getheader(self, key, default=None):
                return self._headers.get(key, default)

        responses = []

        class FakeCon:
            def request(self, method, path, headers=None):
                pass

            def getresponse(self):
                return responses.pop(0)

            def close(self):
                pass

        class FakeURLCache:
            def __init__(self, url):
                self.url_str = url
                self.url = worker.urllib.parse.urlparse(url)
                self.con = None
                self.size = self.get_size()

            def close_connection(self):
                self.con = None

            def get_con(self):
                return FakeCon()

        fake_stub_mod = SimpleNamespace(urlcache=SimpleNamespace(URLCache=FakeURLCache))
        with worker._confined_urlcache(fake_stub_mod):
            # Allowlisted Apple CDN HTTPS redirect succeeds
            responses[:] = [
                FakeResponse({"Location": "https://swcdn.apple.com/content/pkg.ipsw"}, status=302),
                FakeResponse({"Content-length": "4096"}, status=200),
            ]
            cache = fake_stub_mod.urlcache.URLCache(VALID_IPSW_URL)
            self.assertEqual(cache.size, 4096)

            # HTTP downgrade redirect fails closed
            responses[:] = [
                FakeResponse({"Location": "http://updates.cdn-apple.com/downgrade.ipsw"}, status=302),
            ]
            with self.assertRaises(worker.StubWorkerError) as ctx_http:
                fake_stub_mod.urlcache.URLCache(VALID_IPSW_URL)
            self.assertEqual(ctx_http.exception.code, "ipsw_redirect_rejected")

            # Off-CDN host redirect fails closed
            responses[:] = [
                FakeResponse({"Location": "https://evil.example/hijack.ipsw"}, status=302),
            ]
            with self.assertRaises(worker.StubWorkerError) as ctx_host:
                fake_stub_mod.urlcache.URLCache(VALID_IPSW_URL)
            self.assertEqual(ctx_host.exception.code, "ipsw_redirect_rejected")

    def test_b5_b6_b10_atomic_output_cleanup_asset_provenance_and_archive_gaps(self):
        # B6: Group-writable file deep inside Finish Installation.app fails BEFORE prepare_volume
        bad_assets = self._make_assets_dir(complete=True)
        writable = bad_assets / "step2/Finish Installation.app/Contents/Resources/writable.txt"
        writable.write_text("oops", encoding="utf-8")
        os.chmod(writable, 0o664)
        upstream, calls, _, _ = self._build_upstream(device_class="j715ap", collect_fn=lambda *a: None)
        rc, res, _, _ = self._run_cli(upstream, assets_dir=str(bad_assets))
        self.assertEqual(rc, 1)
        self.assertEqual(res["error"]["code"], "unsafe_assets")
        self.assertFalse(any(c[0] == "stub.prepare_volume" for c in calls))

        # B10: CPIO trailing non-zero bytes after TRAILER!!! rejected
        tmp = self.root / "b10-checks"
        tmp.mkdir(mode=0o700)
        pkg = ReferenceFWPackage(str(tmp))
        pkg.add_file("a.bin", ReferenceFWFile("a.bin", b"data-a"))
        pkg.close()
        raw_cpio = (tmp / "firmware.cpio").read_bytes()
        with self.assertRaisesRegex(worker.StubWorkerError, "trailing data"):
            worker._parse_cpio_entries(raw_cpio + b"070701GARBAGE")

        # B10: CPIO vendorfw/.vendorfw.manifest as S_IFDIR rejected
        dir_manifest_path = tmp / "dir-manifest.cpio"
        cpio_w = ReferenceCPIO(str(dir_manifest_path))
        cpio_w.cpio_hdr("vendorfw", ReferenceCPIO.DIR, 0)
        cpio_w.cpio_hdr("vendorfw/.vendorfw.manifest", ReferenceCPIO.DIR, 0)
        cpio_w.close()
        with self.assertRaisesRegex(worker.StubWorkerError, "must be a regular file"):
            worker._parse_cpio_entries(dir_manifest_path.read_bytes())

        # B10: CPIO hardlink entries keyed by (devmajor, devminor, inode) catch devmajor mismatch
        (tmp / "devkey").mkdir(mode=0o700)
        pkg2 = ReferenceFWPackage(str(tmp / "devkey"))
        pkg2.add_file("a.bin", ReferenceFWFile("a.bin", b"same"))
        pkg2.add_file("b.bin", ReferenceFWFile("b.bin", b"same"))
        pkg2.close()
        dev_cpio = bytearray((tmp / "devkey/firmware.cpio").read_bytes())
        b_idx = dev_cpio.index(b"vendorfw/b.bin")
        hdr_start = dev_cpio.rfind(b"070701", 0, b_idx)
        # devmajor is field index 7 (0-indexed: ino, mode, uid, gid, nlink, mtime, filesize, devmajor)
        devmaj_off = hdr_start + 6 + 7 * 8
        dev_cpio[devmaj_off : devmaj_off + 8] = b"00000001"
        with self.assertRaisesRegex(worker.StubWorkerError, "disagrees with entry count"):
            worker._parse_cpio_entries(bytes(dev_cpio))

        # B10: Fallback all_firmware.tar.gz hardlink to absent regular file rejected
        bad_fallback = tmp / "bad-fallback.tar.gz"
        with tarfile.open(bad_fallback, "w:gz") as tf:
            ti = tarfile.TarInfo("fud_firmware/a")
            ti.size = 1
            tf.addfile(ti, io.BytesIO(b"x"))
            hl = tarfile.TarInfo("fud_firmware/bad-link")
            hl.type = tarfile.LNKTYPE
            hl.linkname = "fud_firmware/missing"
            tf.addfile(hl)
        with self.assertRaisesRegex(worker.StubWorkerError, "absent regular entry"):
            worker._verify_fallback_tar_gz(bad_fallback)

        # B10 & B5: Tampered optional asm2214a-apple.bin fails closed AND leaves output_dir empty
        def collect_tampered_asmedia(stub_ins, fw_pkg, fake_stub):
            fw_pkg.add_file(
                "asmedia/asm2214a-apple.bin",
                ReferenceFWFile("asmedia/asm2214a-apple.bin", b"REAL-ASMEDIA-BYTES"),
            )
            # Corrupt the standalone u-boot/asmedia copy after FWPackage writes it
            (Path(fw_pkg.path) / "u-boot/asmedia/asm2214a-apple.bin").write_bytes(b"TAMPERED-BYTES!!!!")
            with tarfile.open("all_firmware.tar.gz", "w:gz") as fallback:
                info = tarfile.TarInfo("fud_firmware/x")
                info.size = 2
                fallback.addfile(info, io.BytesIO(b"ok"))

        upstream_asm, _, _, _ = self._build_upstream(
            device_class="j715ap", collect_fn=collect_tampered_asmedia
        )
        rc_asm, res_asm, _, out_asm = self._run_cli(upstream_asm)
        self.assertEqual(rc_asm, 1)
        self.assertEqual(res_asm["error"]["code"], "invalid_firmware_output")
        self.assertEqual(list(out_asm.iterdir()), [])

    def test_b8_detach_recovery_ramdisk_enforces_st_dev_and_fails_closed(self):
        mp = self.root / "b8-recovery-mp"
        mp.mkdir(mode=0o700)
        actual_dev = os.lstat(mp).st_dev
        # Refuses to detach when st_dev no longer matches expected_dev
        with self.assertRaises(worker.StubWorkerError) as ctx_dev:
            worker._detach_recovery_ramdisk(
                str(mp), expected_dev=actual_dev + 1, parent_dev=actual_dev + 2
            )
        self.assertEqual(ctx_dev.exception.code, "ramdisk_detach_failed")

        # Unconditionally rejects missing (None) or equal (expected_dev == parent_dev) ownership
        for bad_expected, bad_parent in (
            (None, actual_dev),
            (actual_dev, None),
            (actual_dev, actual_dev),
        ):
            with self.assertRaises(worker.StubWorkerError) as ctx_bad:
                worker._detach_recovery_ramdisk(
                    str(mp), expected_dev=bad_expected, parent_dev=bad_parent
                )
            self.assertEqual(ctx_bad.exception.code, "ramdisk_detach_failed")

        # Fails closed on OSError from subprocess.run instead of silently swallowing
        with (
            patch.object(worker.subprocess, "run", side_effect=OSError(errno.EPERM, "denied")),
            self.assertRaises(worker.StubWorkerError) as ctx_os,
        ):
            worker._detach_recovery_ramdisk(
                str(mp), expected_dev=actual_dev, parent_dev=actual_dev + 99
            )
        self.assertEqual(ctx_os.exception.code, "ramdisk_detach_failed")

    def test_b4_restore_bundle_confinement_lstat_root_and_atomic_replace_with_enospc_fallback(self):
        # Symlinked pb_vgid root fails closed even via O_NOFOLLOW
        real_pb = self.root / "real-pb"
        real_pb.mkdir(mode=0o700)
        sym_pb = self.root / "sym-pb"
        sym_pb.symlink_to(real_pb)
        with self.assertRaises(worker.StubWorkerError) as ctx_sym:
            worker._validate_restore_bundle_path(str(sym_pb), "./Restore")
        self.assertEqual(ctx_sym.exception.code, "unsafe_restore_bundle")

        # Symlinked parent of an absent pb_vgid fails closed instead of returning early
        with self.assertRaises(worker.StubWorkerError) as ctx_parent:
            worker._validate_restore_bundle_path(str(sym_pb / "absent-vgid"), "./Restore")
        self.assertEqual(ctx_parent.exception.code, "unsafe_restore_bundle")

        # _replace_confined_regular_at stages atomically and handles pre-replace ENOSPC fallback
        box = self.root / "b4-replace"
        box.mkdir(mode=0o700)
        (box / "src.bin").write_bytes(b"NEW-CONTENT")
        (box / "dst.bin").write_bytes(b"OLD-CONTENT")
        box_fd = os.open(box, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            orig_stage = worker._stage_copy_before_replace
            attempts = {"n": 0}

            def enospc_once(sfd, sname, dfd, *, mode=0o644):
                attempts["n"] += 1
                if attempts["n"] == 1:
                    raise OSError(errno.ENOSPC, "no space left on stub container")
                return orig_stage(sfd, sname, dfd, mode=mode)

            with patch.object(worker, "_stage_copy_before_replace", side_effect=enospc_once):
                worker._replace_confined_regular_at(box_fd, "src.bin", box_fd, "dst.bin")
            self.assertEqual(attempts["n"], 2)
            self.assertEqual((box / "dst.bin").read_bytes(), b"NEW-CONTENT")

            # B4: Post-replace fsync(target_dir_fd) ENOSPC must NEVER delete the already-replaced image
            (box / "src2.bin").write_bytes(b"FINAL-CONTENT")
            orig_fsync = os.fsync

            def fail_dir_fsync(fd):
                if fd == box_fd:
                    raise OSError(errno.ENOSPC, "dir fsync enospc")
                return orig_fsync(fd)

            with (
                patch.object(os, "fsync", side_effect=fail_dir_fsync),
                self.assertRaises(OSError),
            ):
                worker._replace_confined_regular_at(box_fd, "src2.bin", box_fd, "dst.bin")
            self.assertTrue((box / "dst.bin").exists())
            self.assertEqual((box / "dst.bin").read_bytes(), b"FINAL-CONTENT")

            # B4: Symlinked ancestor of an existing pb_vgid fails closed unconditionally
            existing_vgid = real_pb / "existing-vgid"
            existing_vgid.mkdir(mode=0o700)
            with self.assertRaises(worker.StubWorkerError) as ctx_exist_anc:
                worker._validate_restore_bundle_path(str(sym_pb / "existing-vgid"), "./Restore")
            self.assertEqual(ctx_exist_anc.exception.code, "unsafe_restore_bundle")
        finally:
            os.close(box_fd)

    def test_round4_b5_b6_b7_b8_umask_launcher_exec_default_assets_disjoint_and_normal_detach_stdev(
        self,
    ):
        # B6: Non-owner-executable step2_launcher.sh (0644 and 0655) fails closed BEFORE prepare_volume
        for bad_launcher_mode in (0o644, 0o655):
            noexec_assets = self._make_assets_dir(complete=True)
            os.chmod(
                noexec_assets / "step2/Finish Installation.app/Contents/MacOS/step2_launcher.sh",
                bad_launcher_mode,
            )
            upstream_ne, calls_ne, _, _ = self._build_upstream(
                device_class="j715ap", collect_fn=lambda *a: None
            )
            rc_ne, res_ne, _, _ = self._run_cli(upstream_ne, assets_dir=str(noexec_assets))
            self.assertEqual(rc_ne, 1)
            self.assertEqual(res_ne["error"]["code"], "unsafe_assets")
            self.assertFalse(any(c[0] == "stub.prepare_volume" for c in calls_ne))

        # B6/N2: Under helper umask(0o077), staged step2/ dirs stay 0755 & launcher stays 0755,
        # and stub install_files runs under umask 0022 while restoring caller's umask afterwards.
        observed_umasks: list[int] = []

        def collect_min(stub_ins, pkg, fake_stub):
            pkg.add_file("brcm/x.bin", ReferenceFWFile("brcm/x.bin", b"ok"))
            with tarfile.open("all_firmware.tar.gz", "w:gz") as fallback:
                info = tarfile.TarInfo("fud_firmware/x")
                info.size = 2
                fallback.addfile(info, io.BytesIO(b"ok"))

        upstream_um, _, fake_stub_um, _ = self._build_upstream(
            device_class="j715ap", collect_fn=collect_min
        )
        orig_install_files = fake_stub_um.StubInstaller.install_files

        def capture_umask_install(self_inst, cur_os):
            cur_mask = os.umask(0o022)
            os.umask(cur_mask)
            observed_umasks.append(cur_mask)
            return orig_install_files(self_inst, cur_os)

        fake_stub_um.StubInstaller.install_files = capture_umask_install
        good_assets = self._make_assets_dir(complete=True)
        prev_umask = os.umask(0o077)
        try:
            rc_um, res_um, work_um, _ = self._run_cli(upstream_um, assets_dir=str(good_assets))
            after_umask = os.umask(prev_umask)
            os.umask(after_umask)
        finally:
            os.umask(prev_umask)
        self.assertEqual(rc_um, 0)
        self.assertTrue(res_um["ok"])
        self.assertEqual(observed_umasks, [0o022])
        self.assertEqual(after_umask, 0o077)
        self.assertEqual(stat.S_IMODE((work_um / "step2").stat().st_mode), 0o755)
        self.assertEqual(
            stat.S_IMODE((work_um / "step2/Finish Installation.app/Contents/MacOS").stat().st_mode),
            0o755,
        )
        self.assertEqual(
            stat.S_IMODE(
                (work_um / "step2/Finish Installation.app/Contents/MacOS/step2_launcher.sh").stat().st_mode
            ),
            0o755,
        )

        # B5: Invalid stub identity fails BEFORE publishing anything into output_dir
        upstream_id, _, fake_stub_id, _ = self._build_upstream(
            device_class="j715ap", collect_fn=collect_min
        )
        orig_check = fake_stub_id.StubInstaller.check_volume

        def bad_boot_obj(self_inst):
            orig_check(self_inst)
            self_inst.boot_obj_path = ""

        fake_stub_id.StubInstaller.check_volume = bad_boot_obj
        rc_id, res_id, _, out_id = self._run_cli(upstream_id)
        self.assertEqual(rc_id, 1)
        self.assertEqual(res_id["error"]["code"], "stub_identity_invalid")
        self.assertEqual(list(out_id.iterdir()), [])

        # B7: Default assets_dir (from stub.__file__) overlapping --result fails without writing --result
        default_assets = self._make_assets_dir(complete=True)
        os.chmod(default_assets, 0o700)
        upstream_def, _, fake_stub_def, _ = self._build_upstream(
            device_class="j715ap", collect_fn=collect_min
        )
        fake_stub_def.__file__ = str(default_assets / "stub.py")
        work_def, out_def = self._fresh_dirs()
        req_def = self.root / "b7-def-req.json"
        res_inside_assets = default_assets / "keep-asset.json"
        res_inside_assets.write_text("preserve-default-asset", encoding="utf-8")
        req_def.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "target_partition": "disk0s4",
                    "expected_partition_uuid": PART_UUID,
                    "source_os_vgid": SOURCE_VGID,
                    "ipsw": {"version": "26.6.2", "url": VALID_IPSW_URL},
                    "work_dir": str(work_def),
                    "output_dir": str(out_def),
                }
            ),
            encoding="utf-8",
        )
        # B7: Default assets_dir overlap fails BEFORE decoder admission AND produces 0 result writes
        with patch.object(
            omarchy_apple_aea,
            "decoder",
            side_effect=omarchy_apple_aea.AppleInputError("no signed decoder"),
        ):
            rc_def = worker.main(
                ["--request", str(req_def), "--result", str(res_inside_assets)],
                upstream=upstream_def,
            )
        self.assertEqual(rc_def, 2)
        self.assertEqual(res_inside_assets.read_text(encoding="utf-8"), "preserve-default-asset")

        # B7: Invalid schema (with or without empty/invalid assets_dir) overlapping default assets_dir
        # ALWAYS exits 2 with 0 result writes (never overwrites inside default assets_dir).
        for extra_fields in ({}, {"assets_dir": ""}):
            req_def_bad_schema = self.root / f"b7-def-bad-schema-{len(extra_fields)}.json"
            req_def_bad_schema.write_text(
                json.dumps(
                    {
                        "schema_version": 99,
                        "target_partition": "disk0s4",
                        "expected_partition_uuid": PART_UUID,
                        "source_os_vgid": SOURCE_VGID,
                        "ipsw": {"version": "26.6.2", "url": VALID_IPSW_URL},
                        "work_dir": str(work_def),
                        "output_dir": str(out_def),
                        **extra_fields,
                    }
                ),
                encoding="utf-8",
            )
            rc_def_schema = worker.main(
                ["--request", str(req_def_bad_schema), "--result", str(res_inside_assets)],
                upstream=upstream_def,
            )
            self.assertEqual(rc_def_schema, 2)
            self.assertEqual(res_inside_assets.read_text(encoding="utf-8"), "preserve-default-asset")

        # B8: Normal hdiutil detach enforces unified _verify_owned_recovery_mount (mismatch, None, equal)
        mp = self.root / "b8-normal-detach"
        mp.mkdir(mode=0o700)
        invoked: list[list[str]] = []
        proxy = worker._RecoveryMountTracker(
            SimpleNamespace(run=lambda cmd, *a, **kw: invoked.append(cmd) or subprocess.CompletedProcess(cmd, 0)),
            mountpoint=str(mp),
        )
        for bad_parent, bad_attached in ((100, 200), (None, 200), (100, None), (100, 100)):
            proxy.mounted_by_us = True
            proxy.parent_dev = bad_parent
            proxy.attached_dev = bad_attached
            with self.assertRaises(worker.StubWorkerError) as ctx_norm:
                proxy.run(["hdiutil", "detach", "-quiet", str(mp)])
            self.assertEqual(ctx_norm.exception.code, "ramdisk_detach_failed")
        self.assertEqual(invoked, [])


if __name__ == "__main__":
    unittest.main()
