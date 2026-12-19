# SPDX-License-Identifier: MIT
"""N1 (Centauri) firmware on synthetic images, tickets and restore bundles; no Apple files."""
import hashlib
import io
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import omarchy_centauri as centauri  # noqa: E402

# An FTAB-shaped header (magic at 0x20, no ticket) and a few payload bytes.
IMAGE = bytes(0x20) + b"rkosftab" + (1).to_bytes(4, "little") + bytes(4) + b"synthetic N1 image"
# SEQUENCE { IA5String "IM4M", INTEGER 0 }
TICKET = bytes([0x30, 0x09, 0x16, 0x04]) + b"IM4M" + bytes([0x02, 0x01, 0x00])
# The vector aurora-installer's test_centauri.py and CentauriFirmwareTests.swift share.
PERSONALIZED_SHA256 = "82f9fbcd0c2f700dde10f373f7b1d4aacae2bb0e20357dd2e78e1b8745f660af"
FTAB = "Firmware/t2026macG1/Release/ftab.bin"


def identity(device_class="j815ap", wireless=(FTAB,)):
    manifest = {"KernelCache": {"Info": {"Path": "kernelcache.release.mac17j"}}}
    for index, path in enumerate(wireless):
        manifest[f"Wireless1,{['Firmware', 'BTFirmware', 'Other'][index]}"] = {"Info": {"Path": path}}
    return {"Info": {"DeviceClass": device_class}, "Manifest": manifest}


def bundle(root, image=IMAGE, ticket=TICKET, device_class="j815ap"):
    root = Path(root)
    if image is not None:
        (root / FTAB).parent.mkdir(parents=True, exist_ok=True)
        (root / FTAB).write_bytes(image)
    if ticket is not None:
        (root / "centauri").mkdir(exist_ok=True)
        (root / "centauri" / f"centauri.{device_class}.im4m").write_bytes(ticket)
    return str(root)


class PersonalizeTest(unittest.TestCase):
    def test_the_ticket_is_appended_and_named_in_the_header(self):
        out = centauri.personalize(IMAGE, TICKET)
        self.assertEqual(int.from_bytes(out[0x10:0x14], "little"), len(IMAGE))
        self.assertEqual(int.from_bytes(out[0x14:0x18], "little"), len(TICKET))
        self.assertEqual(out[len(IMAGE):], TICKET)
        self.assertEqual(out[:0x10] + out[0x18:len(IMAGE)], IMAGE[:0x10] + IMAGE[0x18:])
        self.assertEqual(hashlib.sha256(out).hexdigest(), PERSONALIZED_SHA256)

    def test_a_long_form_ticket_is_accepted(self):
        body = bytes([0x16, 0x04]) + b"IM4M" + bytes([0x04, 0x81, 200]) + bytes(200)
        ticket = bytes([0x30, 0x81, len(body)]) + body
        self.assertEqual(centauri.personalize(IMAGE, ticket)[len(IMAGE):], ticket)

    def test_images_the_driver_would_refuse_are_refused(self):
        for image in (IMAGE[:0x2f],
                      IMAGE[:0x20] + b"rkosfta_" + IMAGE[0x28:],
                      IMAGE[:0x10] + (0x40).to_bytes(4, "little") + IMAGE[0x14:],
                      IMAGE[:0x14] + (1).to_bytes(4, "little") + IMAGE[0x18:]):
            with self.subTest(image=image[:0x28]), self.assertRaises(centauri.CentauriError):
                centauri.personalize(image, TICKET)

    def test_tickets_that_are_not_one_manifest_are_refused(self):
        for ticket in (b"", TICKET[1:], TICKET + b"\0", TICKET[:4] + b"IM4P" + TICKET[8:],
                       bytes([0x30, 0x81, 0x05]) + TICKET[2:7], bytes([0x30, 0x03, 0x02, 0x01, 0x00])):
            with self.subTest(ticket=ticket), self.assertRaises(centauri.CentauriError):
                centauri.personalize(IMAGE, ticket)

    def test_the_driver_budget_is_kept(self):
        with mock.patch.object(centauri, "BUDGET", len(IMAGE) + len(TICKET) - 1):
            with self.assertRaises(centauri.CentauriError):
                centauri.personalize(IMAGE, TICKET)


class SelectionTest(unittest.TestCase):
    def test_names(self):
        self.assertEqual(centauri.firmware_name("j815"), "apple/centauri/j815-ftab.bin")
        self.assertEqual(centauri.firmware_name("j873g"), "apple/centauri/j873-ftab.bin")
        self.assertEqual(centauri.ticket_path("j815ap"), "centauri/centauri.j815ap.im4m")

    def test_the_one_wireless1_image_is_chosen(self):
        self.assertEqual(centauri.wireless_image(identity()), FTAB)
        # Wi-Fi and Bluetooth components naming the same image are one image.
        self.assertEqual(centauri.wireless_image(identity(wireless=(FTAB, FTAB))), FTAB)

    def test_an_identity_without_an_n1_has_none(self):
        self.assertIsNone(centauri.wireless_image(identity(wireless=())))

    def test_two_images_or_an_unsafe_path_are_refused(self):
        for wireless in ((FTAB, "Firmware/other/ftab.bin"), ("../ftab.bin",), ("/ftab.bin",)):
            with self.subTest(wireless=wireless), self.assertRaises(centauri.CentauriError):
                centauri.wireless_image(identity(wireless=wireless))


class PrepareTest(unittest.TestCase):
    def test_the_j815_gets_its_driver_file_and_the_inputs_for_the_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            name, data, fallback = centauri.prepare(identity(), bundle(tmp))
        self.assertEqual(name, "apple/centauri/j815-ftab.bin")
        self.assertEqual(hashlib.sha256(data).hexdigest(), PERSONALIZED_SHA256)
        self.assertEqual(fallback, {"centauri/j815/ftab.bin": IMAGE,
                                    "centauri/j815/centauri.j815ap.im4m": TICKET})

    def test_a_mac_without_an_n1_gets_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(centauri.prepare(identity("j616sap", wireless=()), tmp))

    def test_missing_inputs_and_another_models_ticket_are_refused(self):
        for image, ticket, device_class in ((None, TICKET, "j815ap"), (IMAGE, None, "j815ap"),
                                            (IMAGE, TICKET, "j813ap")):
            with self.subTest(image=image is not None, ticket=ticket is not None, model=device_class):
                with tempfile.TemporaryDirectory() as tmp:
                    root = bundle(tmp, image, ticket, device_class)
                    with self.assertRaisesRegex(centauri.CentauriError, "startup firmware has no"):
                        centauri.prepare(identity(), root)

    def test_a_device_class_that_is_not_a_mac_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(centauri.CentauriError):
            centauri.prepare(identity("../j815ap"), bundle(tmp))


class ArchiveTest(unittest.TestCase):
    def test_the_inputs_join_the_fallback_archive_and_nothing_else_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "all_firmware.tar.gz")
            with tarfile.open(path, "w:gz") as archive:
                for name, data in (("firmware/wifi/a.txt", b"wifi"), ("centauri/j815/ftab.bin", b"old")):
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    archive.addfile(info, io.BytesIO(data))
            centauri.add_to_archive(path, {"centauri/j815/ftab.bin": IMAGE,
                                           "centauri/j815/centauri.j815ap.im4m": TICKET})
            with tarfile.open(path, "r:gz") as archive:
                members = {info.name: archive.extractfile(info).read() for info in archive.getmembers()}
            self.assertFalse(Path(path + ".centauri").exists())
        self.assertEqual(members, {"firmware/wifi/a.txt": b"wifi", "centauri/j815/ftab.bin": IMAGE,
                                   "centauri/j815/centauri.j815ap.im4m": TICKET})

    def test_a_write_failure_removes_the_temporary_archive_and_keeps_the_original(self):
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "all_firmware.tar.gz")
            with tarfile.open(path, "w:gz") as archive:
                info = tarfile.TarInfo("firmware/wifi/a.txt")
                info.size = 4
                archive.addfile(info, io.BytesIO(b"wifi"))
            original = Path(path).read_bytes()
            with mock.patch("omarchy_centauri.os.replace", side_effect=OSError("disk full")):
                with self.assertRaisesRegex(OSError, "disk full"):
                    centauri.add_to_archive(path, {"centauri/j815/ftab.bin": IMAGE})
            self.assertFalse(Path(path + ".centauri").exists())
            self.assertEqual(Path(path).read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
