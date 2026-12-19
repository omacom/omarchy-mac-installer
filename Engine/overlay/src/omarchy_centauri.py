# SPDX-License-Identifier: MIT
"""Apple N1 (Centauri) Wi-Fi and Bluetooth firmware from the stub's restore files.

The M5 and later Macs have Apple's N1 radio. One FTAB image serves its Wi-Fi
and Bluetooth. The restore image ships one image per N1 generation, named by
the build identity's Wireless1 components, and one ticket per Mac model and
restore variant (Firmware/Manifests/restore/<variant>/centauri/). The N1's
boot ROM starts an image only with its model's ticket in it: the ticket is
appended to the image, and the image's header names it (offset at 0x10, size
at 0x14, little endian). The kernel's centauri driver requests the result as
apple/centauri/<model>-ftab.bin.

Upstream's stub install copies both inputs into the stub's restore bundle:
every component of the identity at its manifest path, and the variant's
manifests directory at the bundle's root. They are read from there, so the
firmware is the stub's own build's.

A Mac whose N1 firmware cannot be made still installs, without Wi-Fi and
Bluetooth; the log says why in one line. The inputs are also kept in
all_firmware.tar.gz under centauri/<model>/, the layout Aurora's
asahi_firmware.centauri rebuilds the same file from on Linux.

Ported from aurora-silicon/aurora-installer (7322ec4, MIT):
asahi_firmware/centauri.py and macOS/Sources/AuroraAppleInstaller/
NativeFirmwareSourcePlan.swift (the Wireless1 image selection).
"""

import io
import os
import re
import tarfile

MAGIC = b"rkosftab"
# The driver loads at most 64 MiB.
BUDGET = 64 << 20
TICKET_BUDGET = 1 << 20
WIRELESS = "Wireless1,"
MODEL = re.compile(r"[jk][0-9]+[a-z]*")
# The T8152 driver's board table names the J873g's file after the J873; every
# other N1 board's driver requests its model's own name.
KERNEL_MODEL = {"j873g": "j873"}


class CentauriError(ValueError):
    """The N1 firmware cannot be made from these inputs."""


def require(condition, why):
    if not condition:
        raise CentauriError(why)


def ticket_path(device_class):
    """The model's ticket, relative to the restore bundle."""
    return f"centauri/centauri.{device_class}.im4m"


def firmware_name(model):
    """The file the N1 driver requests on MODEL."""
    return f"apple/centauri/{KERNEL_MODEL.get(model, model)}-ftab.bin"


def wireless_image(identity):
    """The one N1 image the build identity's Wireless1 components name, or
    None when the identity has no N1. More than one image is refused."""
    paths = set()
    for key, component in sorted(identity.get("Manifest", {}).items()):
        if key.startswith(WIRELESS):
            path = component.get("Info", {}).get("Path")
            require(isinstance(path, str) and path and not path.startswith("/")
                    and ".." not in path.split("/"), f"{key} names no usable path")
            paths.add(path)
    require(len(paths) <= 1, f"the build identity names {len(paths)} different N1 images")
    return paths.pop() if paths else None


def _der_length(data, at):
    require(at + 2 <= len(data), "truncated ticket")
    n = data[at + 1]
    if n < 0x80:
        return n, at + 2
    count = n & 0x7F
    require(1 <= count <= 4 and at + 2 + count <= len(data) and data[at + 2] != 0,
            "invalid ticket length")
    length = int.from_bytes(data[at + 2:at + 2 + count], "big")
    require(length >= 0x80, "noncanonical ticket length")
    return length, at + 2 + count


def validate_ticket(data):
    """An IMG4 manifest: one DER SEQUENCE that is the whole file and starts
    with the IA5String IM4M."""
    require(0 < len(data) <= TICKET_BUDGET and data[0] == 0x30, "the ticket is not a manifest")
    length, content = _der_length(data, 0)
    require(content + length == len(data), "the ticket has trailing or missing bytes")
    require(content + 2 <= len(data) and data[content] == 0x16, "the ticket is not a manifest")
    tag, at = _der_length(data, content)
    require(data[at:at + tag] == b"IM4M", "the ticket is not a manifest")


def personalize(image, ticket):
    """IMAGE with TICKET appended and named in its header."""
    require(0x30 <= len(image) and len(image) + len(ticket) <= BUDGET,
            "the N1 image is out of bounds")
    require(image[0x20:0x28] == MAGIC, "the N1 image is not an FTAB")
    require(image[0x10:0x18] == bytes(8), "the N1 image already carries a ticket")
    validate_ticket(ticket)
    out = bytearray(image)
    out[0x10:0x14] = len(image).to_bytes(4, "little")
    out[0x14:0x18] = len(ticket).to_bytes(4, "little")
    return bytes(out + ticket)


def _read(path, budget):
    try:
        with open(path, "rb") as source:
            data = source.read(budget + 1)
    except FileNotFoundError as error:
        raise CentauriError(f"the startup firmware has no {os.path.basename(path)}") from error
    require(len(data) <= budget, f"{os.path.basename(path)} exceeds its budget")
    return data


def prepare(identity, restore_bundle):
    """(name, firmware, fallback) for this identity's Mac, or None when it has
    no N1. FALLBACK maps all_firmware.tar.gz member names to the inputs."""
    device_class = identity.get("Info", {}).get("DeviceClass", "")
    require(isinstance(device_class, str) and device_class.endswith("ap")
            and MODEL.fullmatch(device_class[:-2]) is not None, "not a Mac model")
    image_path = wireless_image(identity)
    if image_path is None:
        return None
    model = device_class[:-2]
    image = _read(os.path.join(restore_bundle, image_path), BUDGET)
    ticket = _read(os.path.join(restore_bundle, ticket_path(device_class)), TICKET_BUDGET)
    firmware = personalize(image, ticket)
    fallback = {
        f"centauri/{model}/ftab.bin": image,
        f"centauri/{model}/centauri.{device_class}.im4m": ticket,
    }
    return firmware_name(model), firmware, fallback


def add_to_archive(path, members):
    """Rewrite the gzipped tar at PATH with MEMBERS (name -> bytes) added,
    replacing any member of the same name."""
    with tarfile.open(path, "r:gz") as source:
        kept = [(info, source.extractfile(info).read() if info.isreg() else None)
                for info in source.getmembers() if info.name not in members]
    temporary = path + ".centauri"
    try:
        with tarfile.open(temporary, "w:gz") as target:
            for info, data in kept:
                target.addfile(info, io.BytesIO(data) if data is not None else None)
            for name, data in sorted(members.items()):
                info = tarfile.TarInfo(name)
                info.size, info.mode = len(data), 0o644
                target.addfile(info, io.BytesIO(data))
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
