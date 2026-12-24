# SPDX-License-Identifier: MIT
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import omarchy_isp as isp

LEGACY = isp.SetFile(0x248, 0x18200103, "1820_01XX", 0x442C)
IMX558_1921 = isp.SetFile(0x558, 0x19210106, "1921_01XX", 0xAD40)


def blob(entry, fill=0):
    data = bytearray([fill] * ((entry.size + 63) & ~63))
    struct.pack_into(">8I", data, 0, entry.magic, 1, 0, 0, 0x1000000, 0x10000, 0, 0x3C00000)
    return bytes(data)


class IspTests(unittest.TestCase):
    def test_extends_registry_without_changing_inherited_entries(self):
        custom = isp.SetFile(1, 0xABCD1234, "future_01XX", 100)
        result = isp.extended_setfiles([LEGACY, IMX558_1921, custom])
        self.assertEqual(
            result,
            (LEGACY, IMX558_1921, custom, isp.IMX558_1925, isp.IMX958_2224, isp.IMX958_2226),
        )
        self.assertEqual(isp.extended_setfiles(result), result)
        for entry in (isp.IMX558_1925, isp.IMX958_2224, isp.IMX958_2226):
            with self.subTest(entry=entry), self.assertRaises(isp.IspError):
                isp.extended_setfiles([entry._replace(size=64)])

    def test_extracts_1925_full_kernel_size(self):
        data = blob(isp.IMX558_1925, 0xAB)
        output = isp.extract(bytes(4096) + data, [LEGACY])
        self.assertEqual(output, {"apple/isp_1925_03XX.dat": data})
        self.assertEqual(len(next(iter(output.values()))), 52160)

    def test_extracts_2224_full_kernel_size(self):
        data = blob(isp.IMX958_2224, 0xCD)
        output = isp.extract(bytes(4096) + data, [LEGACY])
        self.assertEqual(output, {"apple/isp_2224_01XX.dat": data})
        self.assertEqual(len(next(iter(output.values()))), 28672)

    def test_extracts_2226_full_kernel_size(self):
        data = blob(isp.IMX958_2226, 0xEF)
        output = isp.extract(bytes(4096) + data, [LEGACY])
        self.assertEqual(output, {"apple/isp_2226_02XX.dat": data})
        self.assertEqual(len(next(iter(output.values()))), 28672)

    def test_both_daemons_and_legacy_only_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory / "appleh13camerad").write_bytes(blob(LEGACY))
            self.assertEqual(isp.collect(tmp, [LEGACY]), {"apple/isp_1820_01XX.dat": blob(LEGACY)})
            (directory / "appleh16camerad").write_bytes(blob(isp.IMX558_1925))
            self.assertEqual(set(isp.collect(tmp, [LEGACY])),
                             {"apple/isp_1820_01XX.dat", "apple/isp_1925_03XX.dat"})

    def test_h16_only_and_single_file_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "appleh16camerad"
            path.write_bytes(blob(isp.IMX558_1925))
            self.assertEqual(isp.collect(path, []), isp.collect(tmp, []))
            self.assertTrue(isp.collect(tmp, []))

    def test_deduplicates_identical_and_rejects_conflicting_copies(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = [Path(tmp) / name for name in isp.DAEMON_NAMES]
            for path in paths:
                path.write_bytes(blob(LEGACY))
            self.assertEqual(len(isp.collect(tmp, [LEGACY])), 1)
            paths[1].write_bytes(blob(LEGACY, 2))
            with self.assertRaisesRegex(isp.IspError, "conflicting copies"):
                isp.collect(tmp, [LEGACY])

    def test_truncated_known_setfile_never_published(self):
        for entry in (LEGACY, isp.IMX558_1925):
            with self.subTest(entry=entry), self.assertRaisesRegex(isp.IspError, "truncated"):
                isp.extract(blob(entry)[:-1], [LEGACY])

    def test_bad_header_unknown_magic_and_unaligned_match_ignored(self):
        for word in (2, 3, 4, 5, 6, 7):
            data = bytearray(blob(LEGACY))
            struct.pack_into(">I", data, word * 4, 1)
            self.assertEqual(isp.extract(data, [LEGACY]), {})
        self.assertEqual(isp.extract(blob(LEGACY._replace(magic=0x99999999)), [LEGACY]), {})
        self.assertEqual(isp.extract(b"x" + blob(LEGACY), [LEGACY]), {})
        self.assertEqual(isp.extract(bytes(31), [LEGACY]), {})

    def test_collection_preserves_FWFile_interface(self):
        class FWFile:
            def __init__(self, name, data):
                self.name, self.data = name, data

        class Original:
            def __init__(self, source):
                self.fwfiles = []
                self.load(source)

            def files(self):
                return self.fwfiles

        upstream = SimpleNamespace(ISP_SETFILES=[LEGACY], FWFile=FWFile, ISPFWCollection=Original)
        collection = isp.collection_class(upstream)
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "appleh16camerad").write_bytes(blob(isp.IMX558_1925))
            name, firmware = collection(tmp).files()[0]
            self.assertIsInstance(firmware, FWFile)
            self.assertEqual(name, firmware.name)
            self.assertEqual(firmware.data, blob(isp.IMX558_1925))

    def test_scans_both_usr_sbin_and_usr_libexec_for_both_daemons(self):
        with tempfile.TemporaryDirectory() as tmp:
            recovery = Path(tmp) / "recovery"
            sbin = recovery / "usr" / "sbin"
            libexec = recovery / "usr" / "libexec"
            sbin.mkdir(parents=True)
            libexec.mkdir(parents=True)
            (sbin / "appleh13camerad").write_bytes(blob(LEGACY, 0x11))
            (libexec / "appleh16camerad").write_bytes(
                blob(isp.IMX958_2224, 0x22) + blob(isp.IMX958_2226, 0x33)
            )
            # Upstream stub.py passes "recovery/usr/sbin/".
            result = isp.collect(sbin, [LEGACY])
            self.assertEqual(
                result,
                {
                    "apple/isp_1820_01XX.dat": blob(LEGACY, 0x11),
                    "apple/isp_2224_01XX.dat": blob(isp.IMX958_2224, 0x22),
                    "apple/isp_2226_02XX.dat": blob(isp.IMX958_2226, 0x33),
                },
            )
            self.assertEqual(isp.collect(libexec, [LEGACY]), result)
            self.assertEqual(isp.collect(recovery, [LEGACY]), result)

            # Identical copies across sbin and libexec deduplicate cleanly.
            (sbin / "appleh16camerad").write_bytes(
                blob(isp.IMX958_2224, 0x22) + blob(isp.IMX958_2226, 0x33)
            )
            self.assertEqual(isp.collect(sbin, [LEGACY]), result)
            self.assertEqual(
                isp.find_daemon(recovery, "appleh16camerad"),
                (sbin / "appleh16camerad").resolve(),
            )

            # Conflicting copies across sbin and libexec fail closed.
            (sbin / "appleh16camerad").write_bytes(blob(isp.IMX958_2224, 0x44))
            with self.assertRaisesRegex(isp.IspError, "conflicting copies"):
                isp.collect(sbin, [LEGACY])
            with self.assertRaisesRegex(isp.IspError, "conflicting copies"):
                isp.find_daemon(recovery, "appleh16camerad")

    def test_scans_usr_libexec_even_when_usr_sbin_is_absent(self):
        with tempfile.TemporaryDirectory() as tmp:
            recovery = Path(tmp) / "recovery"
            libexec = recovery / "usr" / "libexec"
            libexec.mkdir(parents=True)
            (libexec / "appleh16camerad").write_bytes(blob(isp.IMX958_2224, 0x55))
            self.assertEqual(
                isp.collect(recovery / "usr" / "sbin", [LEGACY]),
                {"apple/isp_2224_01XX.dat": blob(isp.IMX958_2224, 0x55)},
            )
            self.assertEqual(
                isp.find_daemon(recovery, "appleh16camerad"),
                (libexec / "appleh16camerad").resolve(),
            )

    def test_rejects_traversal_and_escaping_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside = root / "outside"
            outside.mkdir()
            (outside / "appleh16camerad").write_bytes(blob(isp.IMX958_2224, 0x66))

            with self.assertRaisesRegex(isp.IspError, "traversal"):
                isp.collect(root / "recovery" / ".." / "outside", [LEGACY])

            # Escaping libexec directory symlink.
            recovery = root / "recovery1"
            (recovery / "usr" / "sbin").mkdir(parents=True)
            (recovery / "usr" / "libexec").symlink_to(outside)
            with self.assertRaisesRegex(isp.IspError, "escapes"):
                isp.collect(recovery / "usr" / "sbin", [LEGACY])
            with self.assertRaisesRegex(isp.IspError, "escapes"):
                isp.find_daemon(recovery, "appleh16camerad")

            # Escaping daemon file symlink.
            recovery2 = root / "recovery2"
            (recovery2 / "usr" / "sbin").mkdir(parents=True)
            (recovery2 / "usr" / "libexec").mkdir(parents=True)
            (recovery2 / "usr" / "libexec" / "appleh16camerad").symlink_to(
                outside / "appleh16camerad"
            )
            with self.assertRaisesRegex(isp.IspError, "escapes"):
                isp.collect(recovery2 / "usr" / "sbin", [LEGACY])
            with self.assertRaisesRegex(isp.IspError, "escapes"):
                isp.find_daemon(recovery2, "appleh16camerad")

            # Escaping dangling symlink.
            recovery3 = root / "recovery3"
            (recovery3 / "usr" / "sbin").mkdir(parents=True)
            (recovery3 / "usr" / "libexec").mkdir(parents=True)
            (recovery3 / "usr" / "libexec" / "appleh16camerad").symlink_to(
                outside / "missing"
            )
            with self.assertRaisesRegex(isp.IspError, "escapes"):
                isp.collect(recovery3 / "usr" / "sbin", [LEGACY])
            with self.assertRaisesRegex(isp.IspError, "escapes"):
                isp.find_daemon(recovery3, "appleh16camerad")

            # In-tree symlink within recovery/usr deduplicates cleanly.
            recovery4 = root / "recovery4"
            (recovery4 / "usr" / "sbin").mkdir(parents=True)
            (recovery4 / "usr" / "libexec").mkdir(parents=True)
            (recovery4 / "usr" / "sbin" / "appleh16camerad").write_bytes(
                blob(isp.IMX958_2224, 0x77)
            )
            (recovery4 / "usr" / "libexec" / "appleh16camerad").symlink_to(
                Path("..") / "sbin" / "appleh16camerad"
            )
            self.assertEqual(
                isp.collect(recovery4 / "usr" / "sbin", [LEGACY]),
                {"apple/isp_2224_01XX.dat": blob(isp.IMX958_2224, 0x77)},
            )
            self.assertEqual(
                isp.find_daemon(recovery4, "appleh16camerad"),
                (recovery4 / "usr" / "sbin" / "appleh16camerad").resolve(),
            )

            # recovery/usr/sbin symlink pointing to an external regular file
            # MUST NOT bypass directory confinement via standalone-file mode.
            recovery5 = root / "recovery5"
            (recovery5 / "usr").mkdir(parents=True)
            (recovery5 / "usr" / "sbin").symlink_to(outside / "appleh16camerad")
            with self.assertRaisesRegex(isp.IspError, "escapes"):
                isp.collect(recovery5 / "usr" / "sbin", [LEGACY])
            with self.assertRaisesRegex(isp.IspError, "escapes"):
                isp.collect(str(recovery5 / "usr" / "sbin") + "/", [LEGACY])
            with self.assertRaisesRegex(isp.IspError, "escapes"):
                isp.find_daemon(recovery5, "appleh16camerad")

            # recovery/usr/sbin symlink pointing to an in-tree regular file
            # MUST also be rejected as a non-directory.
            recovery6 = root / "recovery6"
            (recovery6 / "usr").mkdir(parents=True)
            (recovery6 / "usr" / "blob").write_bytes(blob(isp.IMX958_2224, 0x88))
            (recovery6 / "usr" / "sbin").symlink_to(Path("blob"))
            with self.assertRaisesRegex(isp.IspError, "not a directory"):
                isp.collect(recovery6 / "usr" / "sbin", [LEGACY])
            with self.assertRaisesRegex(isp.IspError, "not a directory"):
                isp.find_daemon(recovery6, "appleh16camerad")

            # Standalone file symlink escaping its parent directory is refused.
            isolated = root / "isolated"
            isolated.mkdir()
            escape_link = isolated / "escape_daemon"
            escape_link.symlink_to(outside / "appleh16camerad")
            with self.assertRaisesRegex(isp.IspError, "escapes"):
                isp.collect(escape_link, [LEGACY])

            # Regular file passed with a trailing directory separator is refused.
            plain_file = isolated / "regular_file"
            plain_file.write_bytes(blob(isp.IMX958_2224, 0x99))
            with self.assertRaisesRegex(isp.IspError, "not a directory"):
                isp.collect(str(plain_file) + "/", [LEGACY])


if __name__ == "__main__":
    unittest.main()
