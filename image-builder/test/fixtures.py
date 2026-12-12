"""Offline fixtures: a signed candidate set and an image root built from it.

Never uses production secrets or host trust: every key is generated here, in a
temporary GnuPG home, and the trust directory the importer reads is written
beside it.
"""
from __future__ import annotations

import gzip
import hashlib
import importlib.util
import io
import json
import os
import plistlib
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile
import tempfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "a" * 40
BOOT_SOURCE = "b" * 40
RELEASE = "7.0.0-1-ARCH"
# Every supported Mac's kernel device tree, as the trust policy names them,
# with the rc and edge-only trees, which the 7.3 kernel carries for every lane.
_POLICY = json.loads((Path(__file__).resolve().parents[1] / "builder/candidate-trust/policy.json").read_text())
MODELS = tuple(
    tree
    for key in ("device_trees", "rc_device_trees", "edge_device_trees")
    for tree in _POLICY.get(key, [])
)
# The runtime layouts the builder takes, by the omacom/omarchy commit that has
# them: the Apple package list and the pacman template directories it ships,
# and the directories build-mac-image installs pacman.conf and the mirror list
# from. Without a layout, a fixture is an older runtime's: apple-silicon's list
# and aarch64 templates alone.
RUNTIME_LAYOUTS = {
    "e1b0e5e9b": {"apple_list": "omarchy-aarch64-apple.packages", "templates": ("aarch64", "aarch64-apple"),
                  "installed": ("aarch64-apple", "aarch64-apple")},
    "5397950a2": {"apple_list": "omarchy-apple-silicon.packages", "templates": ("aarch64", "apple-silicon"),
                  "installed": ("apple-silicon", "aarch64")},
}


def load(name: str, relative: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


candidate_set = load("candidate_set", "builder/candidate_set.py")
test_image_pin = load("test_image_pin", "builder/test_image_pin.py")
developer_hold = load("developer_hold", "builder/developer_hold.py")
recovery_app = load("recovery_app", "builder/recovery_app.py")
POLICY = json.loads((ROOT / "builder/candidate-trust/policy.json").read_text())

VERSIONS = {
    "omarchy": "4.0.0-1",
    "omarchy-settings": "4.0.0-1",
    "omarchy-mac": "0.1.0-1",
    "omarchy-mac-boot": "20260921-10",
    "linux-aurora": "7.0.0.aurora1-1",
    "linux-aurora-headers": "7.0.0.aurora1-1",
    "limine-mkinitcpio-hook": "1.39.0-2",
    "m1n1-aurora": "1.6.1.aurora20-3",
    "uboot-aurora": "2026.07.asahi2-1",
    "aurora-audio": "4.1.aurora2-1",
    "alsa-ucm-conf-aurora": "10.aurora2-1",
    "speakerguardd": "0.1.0.aurora2-1",
    "omarchy-aurora-firmware": "20261014-2",
    "mesa-aurora": "26.3.0_devel-1",
    "vulkan-aurora": "26.3.0_devel-1",
    "aurora-bless": "0.4.4.aurora2-1",
}


def dtb(model: str) -> bytes:
    body = f"device tree {model}".encode()
    return b"\xd0\x0d\xfe\xed" + struct.pack(">I", 8 + len(body)) + body


def raw_stage1(prefix: bytes = b"stage1") -> bytes:
    body = struct.pack("<II40s192s", 1, 0, b"", b";m1n1/boot.bin")
    return prefix + b"AURORA-S1-CFG01\0" + body + struct.pack("<I", zlib.crc32(body)) + b"STACKBOT"


# Like omacom/omarchy-pkgs#3025's aura: Stage 2 at m1n1-aurora's path and its own raw Stage 1,
# providing m1n1-aurora. Every channel database serves it beside m1n1-aurora; edge installs it.
AURA_VERSION = "1.0.0b18.r20261203-2"
AURA_PROVIDES = ("m1n1=1.6.1.aurora23", "m1n1-aurora=1.6.1.aurora23", "m1n1-neo=1.6.1.aurora23")


def aura_contents() -> dict[str, bytes]:
    return {"usr/lib/asahi-boot/m1n1.bin": b"aura stage 2 payload",
            "usr/share/aura/stage1/aura-raw.bin": raw_stage1(b"aura-stage1"),
            "usr/share/aura/stage1/aura.macho": b"aura macho",
            "usr/share/aura/stage1/aura-boot.macho": b"aura boot object"}


SPEAKERGUARDD_RULES = (
    b'SUBSYSTEM=="sound", DRIVERS=="snd-soc-macaudio", GOTO="speakerguardd_macaudio"\n'
    b'GOTO="speakerguardd_end"\n\nLABEL="speakerguardd_macaudio"\n'
    b'KERNEL=="pcmC*D2c", ATTRS{id}=="AppleJ*", ENV{ACP_IGNORE}="1"\n\n'
    b'KERNEL=="pcmC*D2c", ATTRS{id}=="AppleJ700", TAG+="systemd", ENV{SYSTEMD_WANTS}="speakerguardd.service"\n\n'
    b'LABEL="speakerguardd_end"\n')
SPEAKERGUARDD_SERVICE = (b"[Unit]\nDescription=Speaker Protection Daemon (feed-forward)\n\n[Service]\n"
                         b"ExecStart=/usr/bin/speakerguardd -c /usr/share/speakerguardd -C AppleJ700\n\n"
                         b"[Install]\nWantedBy=multi-user.target\n")
USE_FEEDBACK_GUARD = (b"#!/bin/sh\ntest -r /proc/device-tree/compatible || exit 0\n"
                      b"tr '\\000' '\\n' < /proc/device-tree/compatible | grep -Fxq apple,j700 && exit 1\nexit 0\n")


def default_contents(layout: str | None = None) -> dict[str, dict[str, bytes]]:
    first_boot = b"#!/bin/bash\ncmp -s \"$steps\" <(printf '%s\\n' 'install/hardware/apple/limine-boot.sh')\n"
    contents = {
        "omarchy": {
            "usr/share/doc/omarchy/source-revision": (SOURCE + "\n").encode(),
            "usr/share/omarchy/install/omarchy-apple-silicon.packages": b"# Apple\nomarchy-mac\nomarchy-mac-boot\n",
            "usr/share/omarchy/install/omarchy-base.packages": b"hyprland\n",
        },
        "omarchy-settings": {
            "usr/share/doc/omarchy-settings/source-revision": (SOURCE + "\n").encode(),
            "usr/share/omarchy/default/limine/limine.conf": b"interface_branding: Omarchy Bootloader\n",
        },
        "omarchy-mac": {"usr/share/omarchy-mac/source-revision": (SOURCE + "\n").encode()},
        "omarchy-mac-boot": {
            "usr/share/omarchy-mac/boot-source-revision": (SOURCE + "\n").encode(),
            "usr/lib/omarchy/initcpio/omarchy-mac-encrypt": b"#!/bin/bash\n",
            "usr/lib/omarchy/mac-first-boot/omarchy-mac-first-boot": first_boot,
        },
        "linux-aurora": {
            f"usr/lib/modules/{RELEASE}/vmlinuz": b"MZ aurora kernel",
            f"usr/lib/modules/{RELEASE}/pkgbase": b"linux-aurora\n",
            **{f"usr/lib/modules/{RELEASE}/dtbs/{model}.dtb": dtb(model) for model in MODELS},
            f"usr/lib/modules/{RELEASE}/dtbs/s8000-n66.dtb": dtb("s8000-n66"),
        },
        "linux-aurora-headers": {f"usr/lib/modules/{RELEASE}/build/Makefile": b"# headers\n",
                                 f"usr/lib/modules/{RELEASE}/source": "build"},
        # Like omacom/omarchy-pkgs#1513: Stage 2, the raw Stage 1 and its legacy installer copy.
        "m1n1-aurora": {"usr/lib/asahi-boot/m1n1.bin": b"m1n1 stage 2 payload",
                        "usr/share/m1n1-aurora/stage1/m1n1-raw.bin": raw_stage1(),
                        "usr/share/aura/stage1/aura-raw.bin": raw_stage1()},
        # Like the published package: U-Boot only, its device trees come from the kernel.
        "uboot-aurora": {"usr/lib/asahi-boot/u-boot-nodtb.bin": b"u-boot for apple silicon" * 8},
        "limine-mkinitcpio-hook": {"usr/share/libalpm/scripts/limine-apple-gate": b"#!/bin/bash\n"},
        # The speaker routing of omacom/omarchy-pkgs pkgbuilds/speakerguardd.
        "speakerguardd": {
            "usr/lib/udev/rules.d/95-speakerguardd.rules": SPEAKERGUARDD_RULES,
            "usr/lib/systemd/system/speakerguardd.service": SPEAKERGUARDD_SERVICE,
            "usr/lib/systemd/system/speakersafetyd.service.d/50-j700-guard.conf":
                b"[Service]\nExecCondition=/usr/lib/speakerguardd/use-feedback-guard\n",
            "usr/lib/speakerguardd/use-feedback-guard": USE_FEEDBACK_GUARD,
        },
    }
    if layout:
        install = "usr/share/omarchy/install/"
        runtime = contents["omarchy"]
        runtime[install + RUNTIME_LAYOUTS[layout]["apple_list"]] = runtime.pop(install + "omarchy-apple-silicon.packages")
        runtime[install + "omarchy-aarch64.packages"] = b"# aarch64\nzram-generator\n"
        runtime[install + "omarchy-x86_64-only.packages"] = b"# x86_64 only\nobs-studio\n"
    return contents


def depends(name: str, versions: dict[str, str]) -> list[str]:
    if name == "omarchy":
        return ["omarchy-settings=" + versions["omarchy-settings"].rsplit("-", 1)[0]]
    if name == "omarchy-mac-boot":
        return ["omarchy=" + versions["omarchy"]]
    return []


RELATIONS = {
    "m1n1-aurora": ["replaces = aura", "conflict = m1n1", "conflict = aura", "conflict = m1n1-neo"],
    "linux-aurora": ["conflict = linux-asahi"],
    "mesa-aurora": ["conflict = mesa"],
    "omarchy": ["conflict = omarchy-dev"],
    "omarchy-mac-boot": ["replaces = omarchy-apple-boot", "conflict = omarchy-apple-boot"],
}


CHANNEL_ENTRIES = {
    "linux-aurora-7.3.0.aurora1-1": "%NAME%\nlinux-aurora\n\n%VERSION%\n7.3.0.aurora1-1\n\n"
                                    "%CONFLICTS%\nmesa-aurora<1:26.3.0_devel.20261120.232519.fb3b11e121c\n\n",
    "aura-1.0.0b13.r20261118-1": "%NAME%\naura\n\n%VERSION%\n1.0.0b13.r20261118-1\n\n%REPLACES%\nm1n1-aurora\nm1n1-neo\n\n"
                                 "%CONFLICTS%\nm1n1\nm1n1-aurora\nm1n1-neo\nlinux-aurora<7.3.0\n\n"
                                 "%PROVIDES%\nm1n1=1.6.1.aurora23\nm1n1-aurora=1.6.1.aurora23\nm1n1-neo=1.6.1.aurora23\n\n",
    "omarchy-dev-4.0.0.r8269.g94a8c3c-1": "%NAME%\nomarchy-dev\n\n%VERSION%\n4.0.0.r8269.g94a8c3c-1\n\n"
                                          "%CONFLICTS%\nomarchy\n\n%PROVIDES%\nomarchy\n\n",
    "linux-aurora-next-7.4.0-1": "%NAME%\nlinux-aurora-next\n\n%VERSION%\n7.4.0-1\n\n%PROVIDES%\nlinux-asahi=7.4.0\n\n",
    "omarchy-ane-0.5.14-1": "%NAME%\nomarchy-ane\n\n%VERSION%\n0.5.14-1\n\n%CONFLICTS%\nomarchy-mac-boot<20260101-1\n\n",
    "linux-omarchy-7.3-78": "%NAME%\nlinux-omarchy\n\n%VERSION%\n7.3-78\n\n%PROVIDES%\nWIREGUARD-MODULE\n\n",
    "hyprland-0.52.1-1": "%NAME%\nhyprland\n\n%VERSION%\n0.52.1-1\n\n",
}
DEVELOPER_GUARDED = ["aura", "linux-asahi", "linux-aurora-next", "m1n1", "m1n1-neo", "mesa", "omarchy-apple-boot",
                     "omarchy-dev"]


def write_archive(path: Path, name: str, version: str, files: dict[str, bytes], deps: list[str],
                  arch: str = "aarch64", relations: list[str] = ()) -> None:
    pkginfo = "\n".join([f"pkgname = {name}", f"pkgver = {version}", f"arch = {arch}",
                         *[f"depend = {d}" for d in deps], *relations]) + "\n"
    with tarfile.open(path, "w:xz") as archive:
        metadata = "#mtree\n" + "".join(
            f"./{name} size={len(data)} sha256digest={hashlib.sha256(data).hexdigest()}\n"
            for name, data in {".PKGINFO": pkginfo.encode(), **files}.items() if isinstance(data, bytes))
        for member, data in {".PKGINFO": pkginfo.encode(), ".MTREE": gzip.compress(metadata.encode()), **files}.items():
            info = tarfile.TarInfo(member)
            if isinstance(data, str):
                # A symlink to TARGET.
                info.type, info.linkname = tarfile.SYMTYPE, data
                archive.addfile(info)
                continue
            info.size = len(data)
            info.mode = 0o755 if data.startswith(b"#!") else 0o644
            archive.addfile(info, io.BytesIO(data))


SOCKET_ROOM = 104 - 1 - len("/cg-XXXXXXXX/S.gpg-agent.browser")
PAST = "20200101T000000"


def gnupg_home() -> Path:
    parent = tempfile.gettempdir()
    return Path(tempfile.mkdtemp(prefix="cg-", dir=parent if len(parent) <= SOCKET_ROOM else "/tmp"))


def class_signers(test_class, base: Path, **named) -> None:
    """Sets each NAME of NAMED ({name: (uid or None, Signer options)}) on TEST_CLASS as a Signer under BASE, each
    closed when the class is done, even if a later step of setUpClass fails."""
    for name, (uid, options) in named.items():
        signer = Signer(base / name, **({"uid": uid} if uid else {}), **options)
        test_class.addClassCleanup(signer.close)
        setattr(test_class, name, signer)


class Signer:
    """A throwaway signing key and the trust directory that pins it. SUBKEY "sign" signs with a separate
    signing subkey (signing_fingerprint), "encrypt" adds a subkey that cannot sign; EXPIRED makes a key
    that expired long ago (it signs as of then)."""

    def __init__(self, base: Path, uid: str = "Candidate fixture <fixture@example.invalid>", *,
                 subkey: str | None = None, expired: bool = False) -> None:
        self.home = gnupg_home()
        self.faked = ["--faked-system-time", PAST] if expired else []
        try:
            base.mkdir(parents=True, exist_ok=True)
            self.gpg([*self.faked, "--quick-generate-key", uid, "ed25519", "cert" if subkey == "sign" else "sign", "1d"])
            self.fingerprint = self.fingerprints()[0]
            if subkey:
                self.gpg([*self.faked, "--quick-add-key", self.fingerprint,
                          *(["ed25519", "sign"] if subkey == "sign" else ["cv25519", "encr"]), "1d"])
            self.subkey = self.fingerprints()[1] if subkey else None
            self.signing_fingerprint = self.subkey if subkey == "sign" else self.fingerprint
            self.trust = base / "trust"
            self.trust.mkdir()
            self.export()
            policy = dict(POLICY, primary_fingerprint=self.fingerprint, signing_fingerprint=self.signing_fingerprint,
                          public_key_sha256=candidate_set.digest(self.trust / "public.asc"))
            (self.trust / "policy.json").write_text(json.dumps(policy))
        except BaseException:
            self.close()
            raise

    def fingerprints(self) -> list[str]:
        """The primary key's fingerprint, then each subkey's."""
        return [line.split(":")[9] for line in self.gpg(["--with-colons", "--list-keys"]).decode().splitlines()
                if line.startswith("fpr:")]

    def export(self) -> None:
        (self.trust / "public.asc").write_bytes(self.gpg(["--armor", "--export", self.fingerprint]))

    def revoke(self) -> None:
        """Revokes the key with the revocation certificate gpg made for it, and exports it revoked."""
        certificate = (self.home / "openpgp-revocs.d" / f"{self.fingerprint}.rev").read_text()
        subprocess.run(["gpg", "--homedir", str(self.home), "--batch", "--import"],
                       input=certificate.replace(":-----BEGIN", "-----BEGIN").encode(), check=True,
                       capture_output=True)
        self.export()

    def gpg(self, args: list[str]) -> bytes:
        return subprocess.check_output(["gpg", "--homedir", str(self.home), "--batch", "--pinentry-mode", "loopback",
                                        "--passphrase", "", *args], stderr=subprocess.DEVNULL)

    def sign(self, path: Path) -> None:
        signature = Path(str(path) + ".sig")
        signature.unlink(missing_ok=True)
        self.gpg([*self.faked, "--local-user", self.fingerprint, "--detach-sign", "--no-armor", "-o", str(signature),
                  str(path)])

    def close(self) -> None:
        subprocess.run(["gpgconf", "--homedir", str(self.home), "--kill", "gpg-agent"], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        shutil.rmtree(self.home, ignore_errors=True)


def channel_source(filename: str, lane: str = "edge") -> dict:
    """How the candidate-set tool records a package it took from an Omarchy channel."""
    return {"channel": f"omacom {lane} aarch64", "url": f"https://pkgs.omarchy.org/{lane}/aarch64/{filename}",
            "omacom_signature": "fixture"}


def make_set(directory: Path, signer: Signer, *, versions=None, contents=None, names=None,
             manifest_edit=None, key_signer: Signer | None = None, channel=(), arches=None,
             developer=False, vm=False, source_repository=None, platform_sources=None, sources=None,
             vm_db_edit=None, unsigned=(), signers=None, receipt_edit=None) -> str:
    """Writes a signed set into DIRECTORY; returns its receipt's sha256. Packages
    named in CHANNEL, and any outside the plan (the closure), come from edge.
    DEVELOPER declares a developer-only set; VM adds the macOS VM stack (VM_VERSIONS)
    and its repository database. SOURCE_REPOSITORY names the runtime's repository,
    PLATFORM_SOURCES {name: (repository, commit)} declares platform packages and
    SOURCES {name: source} overrides a package's recorded source. VM_DB_EDIT(entries)
    may rewrite the database's {name: desc} entries; UNSIGNED files get no signature
    and SIGNERS {file: Signer} sign a file with another key."""
    policy = POLICY
    versions = {**VERSIONS, **(VM_VERSIONS if vm else {}), **(versions or {})}
    contents = contents or (vm_contents() if vm else default_contents())
    names = names or (list(VERSIONS) + (list(VM_VERSIONS) if vm else []))
    arches = dict(VM_ARCHES if vm else {}, **(arches or {}))
    platform_sources = platform_sources or {}
    sources = sources or {}
    runtime_repository = source_repository or POLICY["source_repositories"][0]
    contents = dict(contents)
    for name, (_, commit) in platform_sources.items():
        contents[name] = dict(contents[name], **{candidate_set.REVISION_FILES[name]: (commit + "\n").encode()})
    directory.mkdir(parents=True)
    packages = []
    for name in names:
        version = versions[name]
        arch = arches.get(name, "aarch64")
        filename = f"{name}-{version.replace(':', '.')}-{arch}.pkg.tar.xz"
        write_archive(directory / filename, name, version, contents.get(name, {}), depends(name, versions), arch,
                      RELATIONS.get(name, []) if developer else [])
        runtime = name in POLICY["runtime_packages"]
        planned = runtime or name in policy["boot_packages"] + policy["support_packages"]
        if name in sources:
            source = sources[name]
        elif name in platform_sources:
            source = {"repository": platform_sources[name][0], "commit": platform_sources[name][1]}
        elif name in VM_VERSIONS and vm:
            source = {"repository": VM_REPOSITORY, "commit": VM_SOURCE}
        elif name in channel or not planned:
            source = channel_source(f"{name}-{version}-{arch}.pkg.tar.xz")
        else:
            source = {"repository": runtime_repository if runtime else POLICY["boot_repository"],
                      "commit": SOURCE if runtime else BOOT_SOURCE}
        packages.append({
            "name": name, "version": version, "arch": arch, "filename": filename,
            "sha256": candidate_set.digest(directory / filename), "source": source,
        })
    manifest = {"schema": 1, "candidate_only": True, "set": "apple-test-fixture",
                "source": {"repository": runtime_repository, "commit": SOURCE}, "packages": packages}
    if platform_sources:
        manifest["platform_sources"] = {name: commit for name, (_, commit) in platform_sources.items()}
    if developer:
        manifest["developer_only"] = True
    files = [p["filename"] for p in packages]
    if vm:
        entries = {f"{p['name']}-{p['version']}": desc(p["name"], p["version"], p["filename"], directory / p["filename"],
                                                       p["arch"]) for p in packages if p["name"] in VM_STAGED}
        if vm_db_edit:
            entries = vm_db_edit(entries)
        write_db(directory / VM_DB, entries)
        manifest["macos_vm"] = {"sources": {name: VM_SOURCE for name in VM_VERSIONS},
                                "repository_db": {"filename": VM_DB, "sha256": candidate_set.digest(directory / VM_DB)}}
        files.append(VM_DB)
    manifest["set_sha256"] = candidate_set.set_digest(manifest)
    if manifest_edit:
        manifest_edit(manifest)
    (directory / "manifest.json").write_text(json.dumps(manifest, indent=2))
    signing = key_signer or signer
    for name in files:
        if name not in unsigned:
            (signers or {}).get(name, signing).sign(directory / name)
    receipt = {
        "schema": 1, "set": manifest["set"], "manifest_sha256": candidate_set.digest(directory / "manifest.json"),
        "set_sha256": manifest["set_sha256"],
        "signer": {"fingerprint": signing.fingerprint, "key": "candidate-signing-key.asc",
                   "key_sha256": candidate_set.digest(signing.trust / "public.asc")},
        "signatures": [{"file": name, "sha256": candidate_set.digest(directory / name), "signature": name + ".sig",
                        "signature_sha256": candidate_set.digest(directory / (name + ".sig"))
                        if (directory / (name + ".sig")).exists() else "0" * 64}
                       for name in files],
    }
    if receipt_edit:
        receipt_edit(receipt)
    (directory / "signing.json").write_text(json.dumps(receipt, indent=2))
    signing.sign(directory / "signing.json")
    shutil.copy(signing.trust / "public.asc", directory / "candidate-signing-key.asc")
    return candidate_set.digest(directory / "signing.json")


def write_db(path: Path, entries: dict[str, str]) -> None:
    """A pacman repository database holding ENTRIES ({directory: desc text})."""
    with tarfile.open(path, "w:gz") as archive:
        for directory, text in entries.items():
            info = tarfile.TarInfo(f"{directory}/desc")
            data = text.encode()
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))


DEVELOPER_SOURCES = ["example/omarchy-mac"]
DEVELOPER_PLATFORMS = ["example/omarchy-mac-pkgs", "example/omarchy-mac"]
VM_REPOSITORY = "example/omarchy-mac-pkgs"
VM_SOURCE = "d" * 40
PLATFORM_SOURCE = "e" * 40
VM_VERSIONS = {
    "omarchy-macos-vm": "0.1.0-9",
    "qemu-vmapple": "10.1.50.r1b41f5f5-3",
    "mesa-honeykrisp-vmapple": "26.2.6-1",
    "omvm": "0.1.0.r3.g8dc2b1b-1",
    "omvm-uid1-provider": "0.1.0.r3.g8dc2b1b-1",
}
VM_ARCHES = {"omarchy-macos-vm": "any"}
VM_STAGED = ["qemu-vmapple", "mesa-honeykrisp-vmapple", "omvm", "omvm-uid1-provider"]
VM_DB = "omarchy-macos-vm.db.tar.gz"
MACOS_VM_POLICY = {"installed_packages": ["omarchy-macos-vm"], "staged_packages": list(VM_STAGED),
                   "source_repositories": ["omacom/omarchy-mac-pkgs", VM_REPOSITORY], "repository": "omarchy-macos-vm"}
VM_UNIT = b"[Unit]\nDescription=%s\n\n[Service]\nType=oneshot\nExecStart=/usr/lib/omarchy-macos-vm/%s\n\n[Install]\nWantedBy=multi-user.target\n"


def vm_contents() -> dict[str, dict[str, bytes]]:
    """default_contents with the macOS VM stack, and an omarchy-mac-boot whose first boot writes its marker."""
    contents = default_contents()
    boot = contents["omarchy-mac-boot"]
    boot["usr/lib/omarchy/mac-first-boot/omarchy-mac-first-boot"] += b"macos_vm_marker=$root/etc/omarchy/macos-vm.enabled\n"
    contents["omarchy-macos-vm"] = {
        "usr/lib/systemd/system-preset/80-omarchy-macos-vm.preset":
            b"# does nothing until /etc/omarchy/macos-vm.enabled exists\nenable omarchy-macos-vm-setup.service\n"
            b"enable omarchy-macos-vm-vmxfer.service\n",
        "usr/lib/systemd/system/omarchy-macos-vm-setup.service": VM_UNIT % (b"setup", b"omarchy-macos-vm-setup"),
        "usr/lib/systemd/system/omarchy-macos-vm-vmxfer.service": VM_UNIT % (b"vmxfer", b"omarchy-macos-vm-vmxfer"),
        "usr/lib/omarchy-macos-vm/omarchy-macos-vm-setup": b"#!/bin/bash\nstate_dir=$root/var/lib/omarchy/macos-vm\n",
        "usr/lib/omarchy-macos-vm/omarchy-macos-vm-vmxfer": b"#!/bin/bash\n",
        "usr/bin/omarchy-macos-vm": b"#!/bin/bash\n",
    }
    contents["qemu-vmapple"] = {"usr/lib/qemu-vmapple/qemu-system-aarch64": b"\x7fELF qemu"}
    contents["mesa-honeykrisp-vmapple"] = {"usr/lib/mesa-honeykrisp-vmapple/headless/libvulkan_asahi.so": b"\x7fELF mesa"}
    contents["omvm-uid1-provider"] = {"usr/lib/omvm-apple-services/omvm-uid1-provider.ko": b"module"}
    contents["omvm"] = {"usr/bin/omvm": b"#!/bin/bash\n"}
    return contents


def developer_trust(directory: Path, signer: Signer, *, vm=True, edit=None, key: bytes | None = None) -> Path:
    """An explicit developer trust directory for SIGNER: policy.json and public.asc. EDIT(policy) may change it."""
    directory.mkdir(parents=True)
    (directory / "public.asc").write_bytes(key if key is not None else (signer.trust / "public.asc").read_bytes())
    policy = {"schema": 1, "kind": "omarchy-developer-trust", "developer_only": True, "label": "omarchy-vm-beta-dev",
              "primary_fingerprint": signer.fingerprint, "signing_fingerprint": signer.signing_fingerprint,
              "public_key_sha256": candidate_set.digest(directory / "public.asc"),
              "source_repositories": list(DEVELOPER_SOURCES), "platform_repositories": list(DEVELOPER_PLATFORMS)}
    if vm:
        policy["macos_vm"] = json.loads(json.dumps(MACOS_VM_POLICY))
    if edit:
        edit(policy)
    (directory / "policy.json").write_text(json.dumps(policy, indent=2))
    return directory


# ── channel ───────────────────────────────────────────────────────────────
# What edge serves for each runtime role (the policy's channel runtime_packages).
CHANNEL_NAMES = {"omarchy": "omarchy-dev", "omarchy-settings": "omarchy-settings-dev"}
CHANNEL_VERSIONS = dict(VERSIONS, **{"omarchy": "4.0.0.r6971.g492b883-1", "omarchy-settings": "4.0.0.r6971.g492b883-1",
                                     "omarchy-mac": "0.1.4-1", "omarchy-mac-boot": "20261010-1"})


# What rc serves for v4.5.0-rc2: the clean runtime, its pkgver the tag's version.
RC_RELEASE = "v4.5.0-rc2"
RC_VERSIONS = dict(CHANNEL_VERSIONS, **{"omarchy": "4.5.0rc2-1", "omarchy-settings": "4.5.0rc2-1"})
# What stable serves for v4.5.0: the clean runtime at the tag's final version.
STABLE_RELEASE = "v4.5.0"
STABLE_VERSIONS = dict(CHANNEL_VERSIONS, **{"omarchy": "4.5.0-1", "omarchy-settings": "4.5.0-1"})


def channel_trust(base: Path, candidate: Signer, channel: Signer) -> Path:
    """A trust directory pinning CANDIDATE as the candidate test key and CHANNEL as the channel key."""
    trust = base / "channel-trust"
    trust.mkdir(parents=True)
    shutil.copy(candidate.trust / "public.asc", trust / "public.asc")
    (trust / "omarchy-channel.asc").write_bytes(channel.gpg(["--armor", "--export", channel.fingerprint]))
    policy = json.loads((candidate.trust / "policy.json").read_text())
    policy["channel"] = dict(POLICY["channel"], primary_fingerprint=channel.fingerprint.upper(),
                             signing_fingerprint=channel.fingerprint.upper(),
                             public_key_sha256=candidate_set.digest(trust / "omarchy-channel.asc"))
    (trust / "policy.json").write_text(json.dumps(policy))
    return trust


def channel_contents() -> dict[str, dict[str, bytes]]:
    """Each set package's files as edge builds them: the -dev runtime ships no source revision."""
    contents = default_contents("e1b0e5e9b")
    for role in CHANNEL_NAMES:
        contents[role] = {path: data for path, data in contents[role].items() if "source-revision" not in path}
    contents["aura"] = aura_contents()
    return contents


def desc(name: str, version: str, filename: str, path: Path, arch: str, provides=(), deps=()) -> str:
    lines = [("FILENAME", [filename]), ("NAME", [name]), ("VERSION", [version]), ("CSIZE", [str(path.stat().st_size)]),
             ("SHA256SUM", [candidate_set.digest(path)]), ("ARCH", [arch]), ("PROVIDES", list(provides)),
             ("DEPENDS", list(deps))]
    return "".join(f"%{key}%\n" + "".join(v + "\n" for v in values) + "\n" for key, values in lines if values)


def make_channel(directory: Path, signer: Signer, *, versions=None, contents=None, extra=(), unsigned=(),
                 signers=None, entry_edit=None, lane: str = "edge") -> tuple[Path, str]:
    """A LANE snapshot in DIRECTORY: packages/ holds every set archive and its detached signature by
    SIGNER (SIGNERS per name, none for UNSIGNED), and omarchy.db lists them, plus EXTRA (name, version)
    entries. ENTRY_EDIT(name, desc) may rewrite an entry. Edge serves the -dev runtime, rc the clean
    one of RC_RELEASE. Returns the database and its sha256."""
    names = CHANNEL_NAMES if lane == "edge" else {}
    base_versions = dict(VERSIONS, aura=AURA_VERSION)
    base_versions.update({role: version for role, version in
                          {"edge": CHANNEL_VERSIONS, "rc": RC_VERSIONS, "stable": STABLE_VERSIONS}[lane].items()
                          if role in base_versions})
    versions = dict(base_versions, **(versions or {}))
    contents = contents or channel_contents()
    packages = directory / "packages"
    packages.mkdir(parents=True)
    entries = directory / "entries"
    entries.mkdir()
    signers = signers or {}
    settings = names.get("omarchy-settings", "omarchy-settings")
    for role in base_versions:
        name = names.get(role, role)
        version = versions[role]
        filename = f"{name}-{version}-aarch64.pkg.tar.xz"
        settings_dep = settings if lane == "edge" else f"{settings}={versions['omarchy-settings'].rsplit('-', 1)[0]}"
        deps = [settings_dep] if role == "omarchy" else ["omarchy"] if role == "omarchy-mac-boot" else []
        write_archive(packages / filename, name, version, contents.get(role, {}), deps)
        # A None SIGNER leaves every package without its own signer unsigned.
        if name not in unsigned and signers.get(name, signer) is not None:
            signers.get(name, signer).sign(packages / filename)
        provides = [role] if name != role else list(AURA_PROVIDES) if name == "aura" else []
        text = desc(name, version, filename, packages / filename, "aarch64", provides=provides, deps=deps)
        (entries / f"{name}-{version}").mkdir()
        (entries / f"{name}-{version}" / "desc").write_text(entry_edit(name, text) if entry_edit else text)
    for name, version in extra:
        path = packages / f"{name}-{version}-any.pkg.tar.xz"
        write_archive(path, name, version, {}, [], "any")
        (entries / f"{name}-{version}").mkdir()
        (entries / f"{name}-{version}" / "desc").write_text(desc(name, version, path.name, path, "any"))
    database = directory / "omarchy.db"
    subprocess.run(["bsdtar", "-czf", str(database), "-C", str(entries), *sorted(e.name for e in entries.iterdir())],
                   check=True)
    return database, candidate_set.digest(database)


def make_recovery_app(directory: Path, **info_changes) -> str:
    """Synthetic bundle inventory, not a valid code signature or runnable app."""
    files = {
        "Contents/Info.plist": plistlib.dumps(dict({
            "OmarchyRecoveryBuildMode": "recovery", "CFBundleExecutable": "OmarchyRecovery",
            "CFBundleDisplayName": recovery_app.APP.removesuffix(".app"),
            "OmarchyRecoveryDataLayout": "external-install-data-v1",
        }, **info_changes)),
        "Contents/MacOS/OmarchyRecovery": b"synthetic Recovery executable",
        "Contents/Resources/en.lproj/InfoPlist.strings": ('"CFBundleDisplayName" = "' + recovery_app.APP.removesuffix(".app") + '";').encode(),
        "Contents/_CodeSignature/CodeResources": b"synthetic signature resource inventory",
    }
    for name, data in files.items():
        path = directory / recovery_app.APP / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    manifest = directory / "omarchy-recovery-app.json"
    manifest.write_text(json.dumps({"schema": 1, "buildMode": "recovery", "files": {
        name: {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        for name, data in files.items()
    }}, sort_keys=True))
    return candidate_set.digest(manifest)


# ── payload ───────────────────────────────────────────────────────────────
PAYLOAD_MEMBERS = ("esp", "boot.img", "root.img", "omarchy-volume.icns")


def payload_pe(extra: bytes) -> bytes:
    """The start of an ARM64 PE image, as far as the payload check reads it."""
    data = bytearray(0x200)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", data, 0x84, 0xAA64)
    return bytes(data) + extra


def write_payload(zip_path: Path, boot_uuid: str, root_uuid: str, omit: tuple[str, ...] = (),
                  empty: tuple[str, ...] = (), grow: dict[str, int] | None = None, recovery_app: Path | None = None,
                  extra: dict[str, bytes] | None = None) -> None:
    """The payload zip build-mac-image packages, with small stand-ins for its images. OMIT drops members,
    EMPTY truncates them and GROW appends that many zero bytes to each member it names."""
    with tempfile.TemporaryDirectory() as temporary:
        payload = Path(temporary)
        for directory in ("esp/EFI/BOOT", "esp/EFI/Linux", "esp/m1n1", "esp/omarchy"):
            (payload / directory).mkdir(parents=True)
        boot = bytearray(1 << 16)
        boot[0x438:0x43A] = b"\x53\xef"
        boot[0x468:0x478] = bytes.fromhex(boot_uuid.replace("-", ""))
        boot[0x478:0x484] = b"OMARCHY_BOOT"
        (payload / "boot.img").write_bytes(boot)
        root = bytearray(1 << 17)
        root[0x10020:0x10030] = bytes.fromhex(root_uuid.replace("-", ""))
        root[0x10040:0x10048] = b"_BHRfS_M"
        root[0x1012B:0x1012B + 12] = b"OMARCHY_ROOT"
        (payload / "root.img").write_bytes(root)
        (payload / "esp/EFI/BOOT/BOOTAA64.EFI").write_bytes(payload_pe(b"Limine 12.9.0\n"))
        (payload / "esp/EFI/Linux/omarchy_linux-aurora.efi").write_bytes(payload_pe(b".linux\0.initrd\0"))
        (payload / "esp/limine.conf").write_text("interface_branding: Omarchy Bootloader\n//linux-aurora\n"
                                                 "  protocol: efi\n  path: boot():/EFI/Linux/omarchy_linux-aurora.efi\n")
        (payload / "esp/m1n1/boot.bin").write_bytes(b"m1n1" * 64)
        shutil.copy(ROOT / "builder/omarchy-volume.icns", payload / "omarchy-volume.icns")
        (payload / "esp/aurora").mkdir()
        (payload / "esp/aurora/stage1-j700.bin").write_bytes(raw_stage1())
        shutil.copy(payload / "esp/m1n1/boot.bin", payload / "esp/m1n1/boot-j700.bin")
        if recovery_app is not None:
            shutil.copytree(recovery_app, payload / "esp/aurora/recovery")
        for member, data in (extra or {}).items():
            (payload / member).parent.mkdir(parents=True, exist_ok=True)
            (payload / member).write_bytes(data)
        for member in omit:
            (payload / member).unlink()
        for member in empty:
            (payload / member).write_bytes(b"")
        for member, count in (grow or {}).items():
            with (payload / member).open("ab") as stream:
                stream.write(bytes(count))
        zip_path.unlink(missing_ok=True)
        members = [member for member in PAYLOAD_MEMBERS if (payload / member).exists()]
        subprocess.run(["bsdtar", "--format", "zip", "-cf", str(zip_path), *members], cwd=payload, check=True)


# ── image root ────────────────────────────────────────────────────────────
def pe_image(sections: dict[str, bytes]) -> bytes:
    """A minimal PE32+ ARM64 image holding SECTIONS, as a UKI lays them out."""
    optional_size = 240
    header_offset = 64
    table = header_offset + 24 + optional_size
    raw = table + 40 * len(sections)
    raw = (raw + 511) // 512 * 512
    header = bytearray(b"MZ" + b"\0" * 58 + struct.pack("<I", header_offset))
    header += b"PE\0\0" + struct.pack("<HHIIIHH", 0xAA64, len(sections), 0, 0, 0, optional_size, 0x22)
    header += struct.pack("<H", 0x20B) + b"\0" * (optional_size - 2)
    body = b""
    entries = b""
    for name, data in sections.items():
        entries += name.encode().ljust(8, b"\0") + struct.pack("<IIII", len(data), 0, len(data), raw + len(body))
        entries += b"\0" * 16
        body += data
    image = bytes(header) + entries
    return image.ljust(raw, b"\0") + body


def initramfs(members: dict[str, bytes | str]) -> bytes:
    """A newc cpio: bytes are files (executable), str are symlink targets."""
    with tempfile.TemporaryDirectory() as scratch:
        base = Path(scratch)
        for name, value in members.items():
            path = base / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(value, str):
                path.symlink_to(value)
            else:
                path.write_bytes(value)
                path.chmod(0o755)
        names = sorted(members)
        return subprocess.run(["bsdtar", "--format", "newc", "-cf", "-", "-C", scratch, *names],
                              check=True, capture_output=True).stdout


PLYMOUTH_CONFIG = b"[Daemon]\nTheme=omarchy\n# Administrator customizations go in this file\n#[Daemon]\n#Theme=fade-in\n"
PLYMOUTH_DEFAULTS = b"# Distribution defaults.\n[Daemon]\nTheme=bgrt\nShowDelay=0\n"
SPLASH = "quiet splash loglevel=0 plymouth.ignore-serial-consoles"


def plymouth_members(config: bytes | None = PLYMOUTH_CONFIG, theme: bool = True) -> dict[str, bytes]:
    """What mkinitcpio's plymouth hook adds: the configuration, the packaged
    defaults and the chosen theme."""
    members = {"usr/share/plymouth/plymouthd.defaults": PLYMOUTH_DEFAULTS}
    if config is not None:
        members["etc/plymouth/plymouthd.conf"] = config
    if theme:
        members["usr/share/plymouth/themes/omarchy/omarchy.plymouth"] = b"[Plymouth Theme]\nModuleName=script\n"
    return members


def good_initramfs(plymouth: dict[str, bytes] | None = None) -> bytes:
    limine = load("apple_limine", "builder/apple_limine.py")
    members: dict[str, bytes | str] = {name: b"#!/bin/sh\n" for name in limine.INITRD_FILES}
    header = bytearray(64)
    header[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<H", header, 18, 183)
    members["usr/bin/btrfs"] = bytes(header)
    members.update(limine.INITRD_LINKS)
    members.update(plymouth_members() if plymouth is None else plymouth)
    return initramfs(members)


def make_parents(path: Path) -> None:
    """PATH's missing parent directories, each 0755 whatever the umask (the first-boot gate refuses a
    directory others can write)."""
    missing = []
    for parent in path.parents:
        if parent.exists():
            break
        missing.append(parent)
    for parent in reversed(missing):
        parent.mkdir()
        parent.chmod(0o755)


def write(root: Path, relative: str, data: bytes | str, mode: int = 0o644) -> Path:
    path = root / relative
    make_parents(path)
    path.write_bytes(data if isinstance(data, bytes) else data.encode())
    path.chmod(mode)
    return path


def local_package(root: Path, name: str, version: str, files: list[str], provides: tuple[str, ...] = ()) -> None:
    entry = root / "var/lib/pacman/local" / f"{name}-{version}"
    entry.mkdir(parents=True, exist_ok=True)
    provided = "".join(f"{p}\n" for p in provides)
    (entry / "desc").write_text(f"%NAME%\n{name}\n\n%VERSION%\n{version}\n\n"
                                + (f"%PROVIDES%\n{provided}\n" if provides else ""))
    (entry / "files").write_text("%FILES%\n" + "".join(f + "\n" for f in files) + "\n")
    mtree = "#mtree\n" + "".join(
        f"./{f} time=1.0 size={(root / f).stat().st_size} "
        f"sha256digest={hashlib.sha256((root / f).read_bytes()).hexdigest()}\n"
        for f in files if (root / f).is_file())
    (entry / "mtree").write_bytes(gzip.compress(mtree.encode()))


def import_set(set_dir: Path, output: Path, signer: Signer, receipt: str) -> dict:
    return candidate_set.snapshot(set_dir, output, receipt, SOURCE, trust=signer.trust)


# The build identity build-mac-image appends to the image-target manifest.
PACKAGE_SET_SHA256 = "9" * 64
BUILT = "2026-09-28T03:04:05Z"


def set_lines(summary: dict) -> str:
    """The set's lines in the image-target manifest and the factory seal: a channel set names its database."""
    if summary.get("kind") == "channel":
        return f"channel_set={summary['set']}\nchannel_db_sha256={summary['database_sha256']}\n"
    return f"candidate_set={summary['set']}\ncandidate_source_commit={summary['source_commit']}\n"


def image_target(summary: dict, profile: str | None = None) -> str:
    """The image-target manifest build-mac-image writes for SUMMARY's set."""
    profile = profile or ("release" if summary.get("kind") == "channel" else "test")
    return (f"format=1\nplatform=apple-silicon\n{set_lines(summary)}builder_commit={'c' * 40}\n"
            f"builder_tree_clean=true\nimage_profile={profile}\n"
            f"package_set_sha256={PACKAGE_SET_SHA256}\nbuilt={BUILT}\n")


def install_receipt(lane: str = "rc", tag: str = RC_RELEASE, revision: str = "1", date: str = "2026.09.28") -> str:
    """The install receipt build-mac-image writes into a LANE image built for TAG."""
    fields = {"format": "1", "image": f"omarchy-mac-{tag[1:]}-r{revision}-{date}-{PACKAGE_SET_SHA256[:12]}",
              "release_tag": tag, "mac_revision": revision, "lane": lane, "catalog_channel": lane,
              "omarchy_mirror": lane, "omarchy_runtime_package": "omarchy", "omarchy_settings_package": "omarchy-settings",
              "omarchy_image_ref": tag, "package_set_sha256": PACKAGE_SET_SHA256, "built": BUILT}
    return "".join(f"{key}={value}\n" for key, value in fields.items())


def make_root(root: Path, candidates: Path, layout: str | None = None, lane: str = "edge",
              developer: Path | None = None) -> None:
    """An image root that passes inspection against the imported set CANDIDATES,
    with the pacman templates of the runtime LAYOUT (RUNTIME_LAYOUTS) for LANE,
    and, on a release lane, its install receipt. A set with the macOS VM stack is
    staged and sealed with the developer trust directory DEVELOPER. Built under umask
    022 whatever the caller's, as the build's root (pacman) lays files out: the
    directories bsdtar adds and the modes it extracts would otherwise follow the
    caller's umask, which inspection and the first-boot gate refuse."""
    previous = os.umask(0o022)
    try:
        _make_root(root, candidates, layout, lane, developer)
    finally:
        os.umask(previous)


def _make_root(root: Path, candidates: Path, layout: str | None, lane: str, developer: Path | None) -> None:
    summary = imported = json.loads((candidates / "import.json").read_text())

    every = summary["packages"]

    def member(name: str, path: str) -> bytes:
        archive = candidates / next(p["filename"] for p in every if p["name"] == name)
        return subprocess.check_output(["bsdtar", "-xOf", str(archive), path])

    loader = summary.get("boot_loader", candidate_set.DEFAULT_BOOT_LOADER)
    owners_ = candidate_set.required_owners(loader)
    summary = dict(summary, packages=[p for p in summary["packages"]
                                      if p.get("group") not in ("stage1", "macos-vm-staged")])
    root.mkdir(parents=True, exist_ok=True)
    root.chmod(0o755)
    # Every set package's files, as pacman installed them.
    for package in summary["packages"]:
        subprocess.run(["bsdtar", "-xf", str(candidates / package["filename"]), "-C", str(root),
                        "--exclude", ".PKGINFO", "--exclude", ".MTREE"], check=True)
    uuid = "4f4d5801-524f-4f54-8000-000000000001"
    cmdline = f"root=UUID={uuid} rootflags=subvol=@ rw rootfstype=btrfs {SPLASH}"
    write(root, "etc/fstab", f"UUID={uuid} / btrfs noatime,subvol=@ 0 0\n")
    write(root, "etc/default/limine", f'KERNEL_CMDLINE[default]="{cmdline}"\n')
    write(root, "usr/lib/os-release", b'NAME="Arch Linux ARM"\nVERSION_ID=rolling\n')
    (root / "etc/os-release").symlink_to("../usr/lib/os-release")
    kernel = member("linux-aurora", f"usr/lib/modules/{RELEASE}/vmlinuz")
    for path in (f"usr/lib/modules/{RELEASE}/vmlinuz", f"usr/lib/modules/{RELEASE}/pkgbase",
                 *[f"usr/lib/modules/{RELEASE}/dtbs/{m}.dtb" for m in (*MODELS, "s8000-n66")]):
        write(root, path, member("linux-aurora", path))
    m1n1 = member(owners_["usr/lib/asahi-boot/m1n1.bin"], "usr/lib/asahi-boot/m1n1.bin")
    uboot = member(owners_["usr/lib/asahi-boot/u-boot-nodtb.bin"], "usr/lib/asahi-boot/u-boot-nodtb.bin")
    write(root, "usr/lib/asahi-boot/m1n1.bin", m1n1)
    write(root, "usr/lib/asahi-boot/u-boot-nodtb.bin", uboot)
    models = (*MODELS, "s8000-n66")
    dtbs = sorted((f"{m}.dtb" for m in models), key=str.encode)
    stage2 = m1n1 + b"".join(dtb(name.removesuffix(".dtb")) for name in dtbs)
    compressor = zlib.compressobj(wbits=31)
    stage2 += compressor.compress(uboot) + compressor.flush() + b"chosen.asahi,efi-system-partition=EFI\n"
    write(root, "boot/efi/m1n1/boot.bin", stage2)
    write(root, "boot/efi/m1n1/boot-j700.bin", stage2)
    write(root, "boot/efi/aurora/stage1-j700.bin", member(loader["stage1"], candidate_set.STAGE1_PATHS[loader["stage1"]]))
    write(root, "etc/m1n1.conf", "# m1n1 options\nchosen.asahi,efi-system-partition=EFI\nunknown=ignored\n")
    loader = pe_image({".text": b"Limine loader"})
    write(root, "usr/share/limine/BOOTAA64.EFI", loader)
    write(root, "boot/efi/EFI/BOOT/BOOTAA64.EFI", loader)
    osrel = b"VERSION_ID=" + RELEASE.encode() + b"\n" + b'NAME="Arch Linux ARM"\n'
    uki = pe_image({".osrel": osrel, ".cmdline": cmdline.encode() + b" \n\0", ".uname": RELEASE.encode(),
                    ".initrd": good_initramfs(), ".linux": kernel})
    write(root, "boot/efi/EFI/Linux/omarchy_linux-aurora.efi", uki)
    digest = hashlib.blake2b(uki).hexdigest()
    write(root, "boot/efi/limine.conf", "interface_branding: Omarchy Bootloader\n\n/+Omarchy\n//linux-aurora\n"
          f"    protocol: efi\n    path: boot():/EFI/Linux/omarchy_linux-aurora.efi#{digest}\n")
    (root / "boot/efi/omarchy").mkdir(parents=True)
    limine = load("apple_limine", "builder/apple_limine.py")
    owners: dict[str, list[str]] = {}
    for rel, (owner, lines) in limine.MAINTENANCE_HOOKS.items():
        write(root, rel, "[Action]\n" + "\n".join(lines) + "\n")
        if owner:
            owners.setdefault(owner, []).append(rel)
    for rel, owner in limine.MAINTENANCE_HELPERS.items():
        write(root, rel, "#!/bin/bash\n", 0o755)
        owners.setdefault(owner, []).append(rel)
    owners.setdefault("limine", []).append("usr/share/limine/BOOTAA64.EFI")
    versions = {p["name"]: p["version"] for p in summary["packages"]}
    others = {name: "1.0-1" for name in ("limine", "limine-snapper-sync", "aurora-fwextract", "speakersafetyd",
                                         "alsa-ucm-conf-asahi", "asahi-audio", "vulkan-asahi", "asahi-bless", "iwd",
                                         "networkmanager", "bluez", "wireplumber")}
    provides = {p["name"]: (p["role"],) for p in summary["packages"] if p.get("role", p["name"]) != p["name"]}
    replacements = {"aura": "m1n1-aurora", "uboot-aurora": "uboot-asahi", "mesa-aurora": "mesa",
                    "vulkan-aurora": "vulkan-asahi", "aurora-bless": "asahi-bless",
                    "aurora-audio": "asahi-audio", "alsa-ucm-conf-aurora": "alsa-ucm-conf-asahi"}
    for name, role in replacements.items():
        if name in versions:
            provides[name] = (role,)
            others.pop(role, None)
    for name, version in {**versions, **others}.items():
        local_package(root, name, version, owners.get(name, []), provides.get(name, ()))
        if name in versions:
            write(root, f"var/lib/pacman/local/{name}-{version}/mtree", member(name, ".MTREE"))
    state = root / "var/lib/omarchy"
    write(root, "var/lib/omarchy/image/target", image_target(summary))
    (state / "image").chmod(0o755)
    if lane != "edge":
        write(root, "var/lib/omarchy/install-receipt", install_receipt(lane, STABLE_RELEASE if lane == "stable" else RC_RELEASE))
    write(root, "var/lib/omarchy/mac-first-boot/pending", b"")
    write(root, "var/lib/omarchy/mac-first-boot/deferred-steps", "install/hardware/apple/limine-boot.sh\n")
    write(root, "var/lib/omarchy/provisioning/pending", b"")
    write(root, "var/lib/omarchy/limine.enabled", b"")
    write(root, "usr/lib/omarchy/mac-first-boot/omarchy-mac-first-boot",
          member("omarchy-mac-boot", "usr/lib/omarchy/mac-first-boot/omarchy-mac-first-boot"), 0o755)
    wants = root / "etc/systemd/system/multi-user.target.wants"
    wants.mkdir(parents=True, exist_ok=True)
    for unit in ("omarchy-mac-first-boot.service", "omarchy-provision-owner.service"):
        (wants / unit).symlink_to(f"/usr/lib/systemd/system/{unit}")
    template = "[options]\nArchitecture = auto\n"
    template += "".join(f"\n[{r}]\nInclude = /etc/pacman.d/mirrorlist\n" for r in ("core", "extra", "alarm", "aur"))
    template += f"\n[omarchy]\nServer = https://pkgs.omarchy.org/{lane}/$arch\n"
    # A release lane's image takes Arch Linux ARM from that lane's frozen snapshot.
    release_mirror = f"Server = https://arm-{lane}-mirror.omarchy.org/$arch/$repo\n" if lane != "edge" else None
    templates = {"aarch64": (template,
                             release_mirror or "Server = https://mirror.invalid/$arch/$repo\n")}
    for name in RUNTIME_LAYOUTS[layout]["templates"] if layout else ():
        templates.setdefault(name, (f"# {name}\n" + template,
                                    release_mirror or f"Server = https://{name}.mirror.invalid/$arch/$repo\n"))
    for name, (conf, mirrors) in templates.items():
        write(root, f"usr/share/omarchy/default/pacman/{name}/pacman-{lane}.conf", conf)
        write(root, f"usr/share/omarchy/default/pacman/{name}/mirrorlist-{lane}", mirrors)
    conf, mirrors = RUNTIME_LAYOUTS[layout]["installed"] if layout else ("aarch64", "aarch64")
    hold = None
    if developer_hold.developer_image(imported):
        make_parents(root / developer_hold.CHANNEL_DATABASE)
        write_db(root / developer_hold.CHANNEL_DATABASE, CHANNEL_ENTRIES)
        hold = developer_hold.derive(imported, developer_hold.archive_fields(candidates, imported),
                                     root / developer_hold.CHANNEL_DATABASE)
    write(root, "etc/pacman.conf", test_image_pin.render(templates[conf][0].encode(), test_image_pin.pinned(summary),
                                                         retained=hold.block if hold else b""))
    if hold:
        developer_hold.install(hold, root)
    write(root, "etc/pacman.d/mirrorlist", templates[mirrors][1])
    # What the installed-system checks read.
    write(root, "usr/lib/NetworkManager/conf.d/20-omarchy-mac-wifi.conf", "[device]\nwifi.backend=iwd\n")
    write(root, "etc/systemd/system/omarchy-vendor-firmware.service",
          "[Service]\nExecStart=/usr/bin/tar -xf /boot/efi/vendorfw/firmware.tar\n")
    for unit, where in (("NetworkManager.service", "/usr/lib/systemd/system/NetworkManager.service"),
                        ("omarchy-vendor-firmware.service", "/etc/systemd/system/omarchy-vendor-firmware.service"),
                        ("speakersafetyd.service", "/usr/lib/systemd/system/speakersafetyd.service")):
        (wants / unit).symlink_to(where)
    (root / "etc/systemd/system/dbus-org.bluez.service").symlink_to("/usr/lib/systemd/system/bluetooth.service")
    write(root, "usr/share/omarchy/version", "4.0.0\n")
    for rel, data in plymouth_members().items():
        write(root, rel, data)
    # Snapper's root configuration and its /.snapshots, which a real image
    # carries as a btrfs subvolume (the tests say which paths count as one).
    write(root, "etc/snapper/configs/root", 'SUBVOLUME="/"\nFSTYPE="btrfs"\n', 0o640)
    (root / ".snapshots").mkdir(mode=0o750)
    if summary.get("macos_vm"):
        for unit in ("omarchy-macos-vm-setup.service", "omarchy-macos-vm-vmxfer.service"):
            (wants / unit).symlink_to(f"/usr/lib/systemd/system/{unit}")
        for program in ("usr/bin/gpgv", "usr/bin/python3"):
            write(root, program, b"#!/bin/sh\n", 0o755)
        candidate_set.stage_macos_vm(candidates, root, developer, chown=False)


def make_factory(factory: Path, root: Path, summary: dict) -> None:
    """The @factory a build seals from ROOT."""
    shutil.copytree(root, factory, symlinks=True)
    for rel in ("var/lib/omarchy/mac-first-boot", "var/lib/omarchy/provisioning/pending"):
        path = factory / rel
        shutil.rmtree(path) if path.is_dir() else path.unlink()
    write(factory, "var/lib/omarchy/factory-sealed", "format=2\n" + set_lines(summary))


def owner_uid() -> int:
    return os.geteuid()
