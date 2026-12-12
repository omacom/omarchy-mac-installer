"""Inspect a finished Apple image root against the candidate set it was built from.

Every boot component the Mac runs is compared with the bytes the signed set
carries, read from the frozen archives rather than from the image: m1n1's
stage 2 on the ESP (m1n1, the Aurora device trees in C order, U-Boot), the
installed boot payloads, the Limine loader, menu and UKI, the initramfs the
UKI embeds, the hooks that keep them current, the installed versions against
the set and its minimums, and the markers a fresh image's first boot needs.
A missing or mismatched component fails the inspection.
"""
from __future__ import annotations

from datetime import datetime
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tempfile
import unicodedata
import zlib

HERE = Path(__file__).resolve().parent
KERNEL = "linux-aurora"
PLATFORM = "apple-silicon"
LIMINE_STEP = "install/hardware/apple/limine-boot.sh"
# An older runtime's Apple leaf that appends the unsigned [omarchy-aarch64] to pacman.conf.
UNSIGNED_REPOSITORY_STEP = "install/hardware/apple/pacman.sh"
PLYMOUTH_THEME = "omarchy"
PLYMOUTH_CONFIG = "etc/plymouth/plymouthd.conf"
PLYMOUTH_DEFAULTS = "usr/share/plymouth/plymouthd.defaults"
PLYMOUTH_THEME_FILE = f"usr/share/plymouth/themes/{PLYMOUTH_THEME}/{PLYMOUTH_THEME}.plymouth"
# The splash words of mx-mac's qualified boot line: the Mac's device tree
# registers a serial console, and Plymouth shows its text view while one is active.
SPLASH_WORDS = ("quiet", "splash", "plymouth.ignore-serial-consoles")
# The m1n1 options update-m1n1 copies from /etc/m1n1.conf into stage 2.
M1N1_OPTION = re.compile(r"(chosen\.[^=]*|display|mitigations)=.*")
# What the image-target manifest records, in the order the builder writes it.
# The runtime reads format and platform; the rest ties a Mac to its image:
# package_set_sha256 and built, the build identity, name the build's IMAGE and
# PROVENANCE. An image built before the identity was recorded has neither, and
# is still inspected: the identity is both keys or none.
TARGET_FIELDS = ("format", "platform", "candidate_set", "candidate_source_commit", "builder_commit",
                 "builder_tree_clean", "image_profile", "package_set_sha256", "built")
# A channel image names its set and the channel database it came from instead.
CHANNEL_TARGET_FIELDS = ("format", "platform", "channel_set", "channel_db_sha256", "builder_commit",
                         "builder_tree_clean", "image_profile", "package_set_sha256", "built")
IDENTITY_FIELDS = ("package_set_sha256", "built")
# The candidate set's name and the build time, as the builder writes them.
CANDIDATE_SET_NAME = re.compile(r"[A-Za-z0-9._-]+")
BUILT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")


def build_time(value: str) -> bool:
    """VALUE is a UTC build time as the builder writes it: YYYY-MM-DDTHH:MM:SSZ, a real instant."""
    if BUILT.fullmatch(value) is None:
        return False
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return False
    return True


def _load(name: str, file: str):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


candidate_set = _load("candidate_set", "candidate_set.py")
limine = _load("apple_limine", "apple_limine.py")
installed_system = _load("verify_installed_system", "verify_installed_system.py")
test_image_pin = _load("test_image_pin", "test_image_pin.py")
developer_hold = _load("developer_hold", "developer_hold.py")
channel_set = _load("channel_set", "channel_set.py")


class InspectionError(RuntimeError):
    pass


def require(ok: bool, message: str) -> None:
    if not ok:
        raise InspectionError(message)


class Candidates:
    """The frozen, imported set: import.json and its archives. A candidate set
    (candidate_set.py), or a channel set (channel_set.py, kind "channel"), whose
    runtime packages name the role they fill (omarchy-dev fills omarchy)."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.summary = json.loads((directory / "import.json").read_text())
        self.packages = {p["name"]: p for p in self.summary["packages"]}
        self.kind = self.summary.get("kind", "candidate")
        # Which package installs Stage 2 and which one's raw Stage 1 the Neo
        # enrolls (a channel lane may name its own; inspect() holds it to the policy).
        self.loader = self.summary.get("boot_loader", candidate_set.DEFAULT_BOOT_LOADER)
        require(candidate_set.valid_boot_loader(self.loader), "the set names an invalid boot loader")
        self.boot_owners = candidate_set.required_owners(self.loader)
        # The raw Stage 1 a MacBook Neo enrolls from an image without the Mach-O
        # Stage 1, or under an engine older than the one that boots it by chip.
        self.stage1 = candidate_set.STAGE1_PATHS[self.loader["stage1"]]
        require("hardware_profile" not in self.summary, "the set records a retired hardware profile")
        require(self.kind in ("candidate", "channel"), f"the set is of an unknown kind: {self.kind}")
        self.roles = {p.get("role", p["name"]): p["name"] for p in self.summary["packages"]}
        self.installed = {name: p for name, p in self.packages.items()
                          if p.get("group") not in ("stage1", "macos-vm-staged")}
        self._listings: dict[str, list[str]] = {}

    def target_fields(self) -> tuple[str, ...]:
        return CHANNEL_TARGET_FIELDS if self.kind == "channel" else TARGET_FIELDS

    def target_set(self) -> dict[str, str]:
        """The set's lines in the image-target manifest and the factory seal."""
        if self.kind == "channel":
            return {"channel_set": self.summary["set"], "channel_db_sha256": self.summary["database_sha256"]}
        return {"candidate_set": self.summary["set"], "candidate_source_commit": self.summary["source_commit"]}

    def runtime_names(self) -> set[str]:
        """Runtime packages named apart from their role: a channel's -dev desktop."""
        return {name for role, name in self.roles.items() if role != name}

    def archive(self, name: str) -> Path:
        return self.directory / self.packages[name]["filename"]

    def member(self, name: str, path: str) -> bytes:
        return subprocess.check_output(["bsdtar", "-xOf", str(self.archive(name)), path])

    def listing(self, name: str) -> list[str]:
        if name not in self._listings:
            output = subprocess.check_output(["bsdtar", "-tf", str(self.archive(name))], text=True)
            self._listings[name] = [p.removeprefix("./") for p in output.splitlines() if not p.endswith("/")]
        return self._listings[name]

    def drops_asahi_alarm(self) -> bool:
        """Whether the set's omarchy-mac ships an executable omarchy-mac-drop-asahi-alarm (0.2.8+)."""
        name = self.roles.get("omarchy-mac")
        if name is None or name not in self.installed:
            return False
        probe = subprocess.run(
            ["bsdtar", "--no-recursion", "-tvf", str(self.archive(name)), "usr/bin/omarchy-mac-drop-asahi-alarm"],
            capture_output=True, text=True,
        )
        return probe.returncode == 0 and bool(re.match(r"^-[r-][w-]x", probe.stdout))

    def kernel_release(self) -> str:
        kernels = [p for p in self.listing(KERNEL) if PurePosixPath(p).match("usr/lib/modules/*/vmlinuz")]
        require(len(kernels) == 1, "the candidate kernel carries no single vmlinuz")
        return PurePosixPath(kernels[0]).parts[3]

    def dtbs(self) -> list[str]:
        release = self.kernel_release()
        names = [p for p in self.listing(KERNEL) if PurePosixPath(p).match(f"usr/lib/modules/{release}/dtbs/*.dtb")]
        # update-m1n1 concatenates its glob in C collation: bytewise.
        return sorted(names, key=lambda path: path.encode())


def installed_versions(root: Path) -> dict[str, str]:
    versions = {}
    for entry in (root / "var/lib/pacman/local").iterdir():
        desc = entry / "desc"
        if desc.is_file():
            lines = desc.read_text().splitlines()
            versions[lines[lines.index("%NAME%") + 1]] = lines[lines.index("%VERSION%") + 1]
    return versions


def check_candidate_versions(root: Path, candidates: Candidates, report: dict) -> str:
    versions = installed_versions(root)
    report["installed_versions"] = {name: versions.get(name) for name in sorted(candidates.packages)}
    for name, package in candidates.installed.items():
        require(versions.get(name) == package["version"],
                f"{name} is {versions.get(name) or 'not installed'}, the set has {package['version']}")
    for name in sorted(set(candidates.packages) - set(candidates.installed)):
        why = ("stages it for first boot only" if candidates.packages[name].get("group") == "macos-vm-staged"
               else "carries it only for its raw Stage 1")
        require(name not in versions, f"{name} is installed, but the set {why}")
    return f"all {len(candidates.installed)} candidate packages installed at the set's versions"


def check_runtime_sources(root: Path, candidates: Candidates, report: dict) -> str:
    """The commit each runtime package was built from, as the importer verified
    it: the set's source commit, or the one the set declares for a platform
    package. The installed package records it too. A channel set's runtime
    records a commit where its package ships a source revision (the platform
    packages); the -dev desktop ships none and is held to one version, the set's
    archives and the channel database instead."""
    if candidates.kind == "channel":
        return check_channel_runtime_sources(root, candidates, report)
    sources = {}
    for name, package in sorted(candidates.packages.items()):
        if package.get("group") != "runtime":
            continue
        commit = package.get("source_commit", "")
        require(re.fullmatch(r"[0-9a-f]{40}", commit) is not None, f"the candidate set records no source commit for {name}")
        path = root / candidate_set.REVISION_FILES[name]
        require(path.is_file() and path.read_text().strip() == commit, f"/{candidate_set.REVISION_FILES[name]} does not name {commit}")
        sources[name] = commit
    require(sources.get("omarchy") == sources.get("omarchy-settings") == candidates.summary["source_commit"],
            "the runtime is not built from the set's source commit")
    report["runtime_sources"] = sources
    others = sorted(f"{name} {commit[:12]}" for name, commit in sources.items() if commit != candidates.summary["source_commit"])
    return f"runtime from {candidates.summary['source_commit'][:12]}" + (f"; {', '.join(others)}" if others else "")


def check_channel_runtime_sources(root: Path, candidates: Candidates, report: dict) -> str:
    sources = {}
    for name, package in sorted(candidates.packages.items()):
        if package.get("group") != "runtime" or "source_commit" not in package:
            continue
        commit = package["source_commit"]
        relative = candidate_set.REVISION_FILES[package["role"]]
        require(re.fullmatch(r"[0-9a-f]{40}", commit) is not None, f"the channel set records no source commit for {name}")
        require((root / relative).is_file() and (root / relative).read_text().strip() == commit,
                f"/{relative} does not name {commit}")
        sources[name] = commit
    desktop = candidates.packages[candidates.roles["omarchy"]], candidates.packages[candidates.roles["omarchy-settings"]]
    require(desktop[0]["version"] == desktop[1]["version"], "the runtime and its settings are not one version")
    require(sources, "the channel set records no runtime source commit")
    report["runtime_sources"] = sources
    return (f"runtime {desktop[0]['name']} {desktop[0]['version']} from the channel database "
            f"{candidates.summary['database_sha256'][:12]}; " + ", ".join(f"{n} {c[:12]}" for n, c in sources.items()))


def check_apple_packages(root: Path, report: dict) -> str:
    """Every package the image's Apple list names is installed, reading the list
    build-mac-image took: omarchy-aarch64-apple.packages, else an older
    runtime's omarchy-apple-silicon.packages or omarchy-apple.packages, never a
    link."""
    path = next((root / name for name in candidate_set.APPLE_LISTS
                 if (root / name).is_file() and not (root / name).is_symlink()), None)
    require(path is not None, "the image " + candidate_set.NO_APPLE_LIST)
    names = [fields[0] for fields in map(str.split, path.read_text().splitlines())
             if fields and not fields[0].startswith("#")]
    require(bool(names), f"{path.name} names no package")
    packages = installed_system.installed_provides(root)
    # The image installs aurora-bless where the list names asahi-bless. An image
    # built with asahi-alarm carries its tools where the list names aurora's; it
    # also names [asahi-alarm], which inspection refuses, so such an image
    # is inspected with its own builder (IMAGE's builder_commit).
    filled = set(packages) | installed_system.aurora_replaced(packages)
    filled |= {name for name, legacy in installed_system.LEGACY_NAMES.items() if legacy in packages}
    report["apple_package_list"] = path.name
    missing = [name for name in names if name not in filled]
    require(not missing, f"{path.name} names packages that are not installed: {' '.join(missing)}")
    return f"all {len(names)} packages of {path.name} installed"


def check_minimum_versions(root: Path, policy: dict, loader: dict = candidate_set.DEFAULT_BOOT_LOADER) -> str:
    """Every minimum holds for the installed package. The boot loader packages LOADER does not
    install are exempt: one is refused, and a Stage 1 source's archive met its minimum when the set
    was frozen."""
    versions = installed_versions(root)
    details = []
    exempt = set(candidate_set.STAGE1_PATHS) - {loader["stage2"]}
    for name, minimum in sorted(policy["minimum_versions"].items()):
        if name in exempt:
            continue
        installed = versions.get(name)
        require(installed is not None, f"{name} is not installed")
        require(candidate_set.vercmp(installed, minimum) >= 0, f"{name} {installed} is below the minimum {minimum}")
        details.append(f"{name} {installed} >= {minimum}")
    return "; ".join(details)


# speakerguardd (omacom/omarchy-pkgs pkgbuilds/speakerguardd) protects the
# J700's speakers, and speakersafetyd every other Mac's. One image installs
# both, so each must stand down where the other runs.
SPEAKER_RULES_DIRS = ("usr/lib/udev/rules.d", "etc/udev/rules.d")
SPEAKERGUARDD_RULES = "usr/lib/udev/rules.d/95-speakerguardd.rules"
SPEAKERGUARDD_UNIT = "speakerguardd.service"
SPEAKERSAFETYD_GUARD = "usr/lib/systemd/system/speakersafetyd.service.d/50-j700-guard.conf"
FEEDBACK_GUARD = "usr/lib/speakerguardd/use-feedback-guard"


def check_speaker_routing(root: Path) -> str:
    """speakerguardd starts only for the J700's speaker codec, from its udev
    rule, and is never enabled on its own; speakersafetyd skips the J700."""
    require((root / SPEAKERGUARDD_RULES).is_file(), f"/{SPEAKERGUARDD_RULES} is missing")
    wants = []
    for directory in SPEAKER_RULES_DIRS:
        for rules in sorted((root / directory).glob("*.rules")) if (root / directory).is_dir() else ():
            for number, line in enumerate(rules.read_text(errors="replace").splitlines(), 1):
                if SPEAKERGUARDD_UNIT in line and "SYSTEMD_WANTS" in line and not line.lstrip().startswith("#"):
                    wants.append((f"/{rules.relative_to(root)}:{number}", line))
    require(wants, f"no udev rule starts {SPEAKERGUARDD_UNIT}")
    for where, line in wants:
        require('ATTRS{id}=="AppleJ700"' in line, f"{where} starts {SPEAKERGUARDD_UNIT} for more than the AppleJ700 codec")
    # The image's links point into the image, so they may dangle here: lexists, not exists.
    enabled = sorted(f"/{wants.relative_to(root)}/{SPEAKERGUARDD_UNIT}" for base in ("etc/systemd/system", "usr/lib/systemd/system")
                     if (root / base).is_dir() for wants in (root / base).glob("*.wants")
                     if os.path.lexists(wants / SPEAKERGUARDD_UNIT))
    require(not enabled, f"{SPEAKERGUARDD_UNIT} is enabled for every Mac: " + ", ".join(enabled))
    guard = root / SPEAKERSAFETYD_GUARD
    require(guard.is_file(), f"/{SPEAKERSAFETYD_GUARD} is missing, so speakersafetyd also runs on the J700")
    lines = [line.strip() for line in guard.read_text(errors="replace").splitlines()]
    require("[Service]" in lines and f"ExecCondition=/{FEEDBACK_GUARD}" in lines[lines.index("[Service]"):],
            f"/{SPEAKERSAFETYD_GUARD} does not hold speakersafetyd to /{FEEDBACK_GUARD}")
    condition = root / FEEDBACK_GUARD
    require(condition.is_file() and os.access(condition, os.X_OK), f"/{FEEDBACK_GUARD} is missing or not executable")
    require("apple,j700" in condition.read_text(errors="replace"), f"/{FEEDBACK_GUARD} does not test for the J700")
    return (f"{SPEAKERGUARDD_UNIT} starts only for AppleJ700 ({len(wants)} udev rule) and is not enabled; "
            "speakersafetyd skips the J700")


def check_refused(root: Path, policy: dict, loader: dict = candidate_set.DEFAULT_BOOT_LOADER) -> str:
    refused = candidate_set.refused_packages(policy, loader)
    present = sorted(set(refused) & set(installed_versions(root)))
    require(not present, "refused packages are installed: " + ", ".join(present))
    return "none of " + ", ".join(refused) + " installed"


def check_boot_loader(candidates: Candidates, policy: dict) -> str:
    """The set's boot loader is the one the policy gives its lane (a candidate set's is the default)."""
    lane = candidates.summary.get("channel") if candidates.kind == "channel" else None
    expected = candidate_set.boot_loader(policy, lane)
    require(candidates.loader == expected,
            f"the set's boot loader {candidates.loader} is not the policy's {expected}")
    source = candidate_set.stage1_only(expected)
    require(source is None or candidates.packages.get(source, {}).get("group") == "stage1",
            f"the set does not carry {source} for its raw Stage 1")
    return (f"Stage 2 from {expected['stage2']}, the MacBook Neo's raw Stage 1 from {expected['stage1']}"
            + (" (its archive; never installed)" if source else ""))


def check_installed_payloads(root: Path, candidates: Candidates) -> str:
    release = candidates.kernel_release()
    expected = {
        "usr/lib/asahi-boot/m1n1.bin": candidates.boot_owners["usr/lib/asahi-boot/m1n1.bin"],
        "usr/lib/asahi-boot/u-boot-nodtb.bin": candidates.boot_owners["usr/lib/asahi-boot/u-boot-nodtb.bin"],
        f"usr/lib/modules/{release}/vmlinuz": KERNEL,
    }
    expected.update({path: KERNEL for path in candidates.dtbs()})
    for path, package in expected.items():
        installed = root / path
        require(installed.is_file() and not installed.is_symlink(), f"/{path} is missing")
        require(installed.read_bytes() == candidates.member(package, path), f"/{path} is not {package}'s from the set")
    # The J700 raw pair (the engine's PRE_MACHO_STAGE1 and PRE_MACHO_STAGE2, and
    # what older engines enroll on every Neo).
    stage1 = root / "boot/efi/aurora/stage1-j700.bin"
    stage2 = root / "boot/efi/m1n1/boot-j700.bin"
    require(stage1.is_file() and not stage1.is_symlink()
            and stage1.read_bytes() == candidates.member(candidates.loader["stage1"], candidates.stage1),
            f"the J700 Stage 1 does not match the authenticated {candidates.loader['stage1']} package")
    require(stage2.is_file() and not stage2.is_symlink()
            and stage2.read_bytes() == (root / "boot/efi/m1n1/boot.bin").read_bytes(),
            "the J700 Stage 2 does not match the inspected common bundle")
    return f"m1n1, U-Boot, the kernel and {len(candidates.dtbs())} device trees match the set's archives"


# What U-Boot with aurora-silicon/u-boot#32 (62ee4709) carries: it reads the
# window an execute-window Mac's kernel must run in. Without it U-Boot places
# the kernel wherever its allocator likes, and the kernel keeps every CPU but
# the boot CPU offline (a J616s on the confined Stage 2, 2026-11-20).
CTXR_WINDOW_PROPERTY = b"aurora,ctxr-exec-window"


def check_ctxr_uboot(root: Path, candidates: Candidates) -> str:
    """An image that boots M4-and-later Macs through the confined Stage 2
    (esp/m1n1/boot-ctxr.bin) carries a U-Boot that keeps Linux in the window."""
    confined = root / "boot/efi/m1n1/boot-ctxr.bin"
    if not confined.exists() and not confined.is_symlink():
        return "no confined Stage 2: no execute-window Mac boots this image"
    # The staged copies are what an execute-window Mac loads: the confined Stage 2 is the
    # inspected common bundle, and the Mach-O Stage 1 is the authenticated aura's.
    require(confined.is_file() and not confined.is_symlink()
            and confined.read_bytes() == (root / "boot/efi/m1n1/boot.bin").read_bytes(),
            "the confined Stage 2 does not match the inspected common bundle")
    require(candidates.loader["stage2"] == "aura",
            f"the image carries the confined Stage 2, but its Stage 2 comes from {candidates.loader['stage2']}, not aura")
    macho, path = root / "boot/efi/aurora/stage1.macho", "usr/share/aura/stage1/aura-boot.macho"
    require(macho.is_file() and not macho.is_symlink()
            and macho.read_bytes() == candidates.member(candidates.loader["stage2"], path),
            f"the Mach-O Stage 1 does not match the authenticated {candidates.loader['stage2']} package")
    path = "usr/lib/asahi-boot/u-boot-nodtb.bin"
    uboot = candidates.member(candidates.boot_owners[path], path)
    require(CTXR_WINDOW_PROPERTY in uboot,
            "the image boots execute-window Macs, but its U-Boot does not read "
            "aurora,ctxr-exec-window (aurora-silicon/u-boot#32): their kernels would run on the boot CPU alone")
    return "U-Boot keeps Linux inside the CTXR window (aurora-silicon/u-boot#32)"


def m1n1_stage2(root: Path, candidates: Candidates, report: dict) -> str:
    """m1n1/boot.bin is the set's m1n1, then every Aurora device tree in C
    order, then the set's U-Boot gzipped, then m1n1 options only."""
    data = limine.regular(root / "boot/efi/m1n1/boot.bin")
    m1n1 = candidates.member(candidates.boot_owners["usr/lib/asahi-boot/m1n1.bin"], "usr/lib/asahi-boot/m1n1.bin")
    require(data.startswith(m1n1), "m1n1/boot.bin does not start with the set's m1n1")
    offset = len(m1n1)
    names = candidates.dtbs()
    for path in names:
        dtb = candidates.member(KERNEL, path)
        require(data[offset:offset + len(dtb)] == dtb,
                f"m1n1/boot.bin does not carry {PurePosixPath(path).name} from the set's kernel at its place")
        offset += len(dtb)
    require(data[offset:offset + 4] != b"\xd0\x0d\xfe\xed", "m1n1/boot.bin carries a device tree the set's kernel lacks")
    uboot, rest = limine.gunzip_prefix(data[offset:])
    require(uboot == candidates.member(candidates.boot_owners["usr/lib/asahi-boot/u-boot-nodtb.bin"], "usr/lib/asahi-boot/u-boot-nodtb.bin"),
            "m1n1/boot.bin's U-Boot is not the set's")
    options = m1n1_options(root)
    require(rest == options, "m1n1/boot.bin does not end with exactly the image's m1n1 options")
    report["m1n1_stage2"] = {"device_trees": len(names), "bytes": len(data),
                             "options": options.decode(errors="replace").splitlines()}
    return f"m1n1 + {len(names)} device trees (C order) + U-Boot, all from the set"


def m1n1_options(root: Path) -> bytes:
    """What update-m1n1 appends from the image's /etc/m1n1.conf: sh's `read line`
    drops an unterminated last line, strips blanks and removes backslashes."""
    config = root / "etc/m1n1.conf"
    if not config.exists() and not config.is_symlink():
        return b""
    text = limine.regular(config).decode()
    text = re.sub(r"\\\n", "", text)
    lines = text.split("\n")[:-1]
    kept = []
    for line in lines:
        line = re.sub(r"\\(.)", r"\1", line).strip(" \t")
        if M1N1_OPTION.fullmatch(line):
            kept.append(line + "\n")
    return "".join(kept).encode()


def extract(candidates: Candidates, name: str, into: Path) -> Path:
    destination = into / name
    destination.mkdir()
    subprocess.run(["bsdtar", "-xpf", str(candidates.archive(name)), "-C", str(destination),
                    "--exclude", ".PKGINFO", "--exclude", ".BUILDINFO", "--exclude", ".MTREE",
                    "--exclude", ".INSTALL", "--exclude", ".CHANGELOG"], check=True)
    return destination


def check_candidate_files(root: Path, candidates: Candidates, report: dict) -> str:
    """Every file every runtime and boot package of the set carries is in the
    image with the set's bytes. The closure's packages are held to the set's
    versions and archives (candidate-versions, PROVENANCE): the runtime may
    change their files, as it restyles the Yaru icons."""
    counts, changed = 0, []
    planned = sorted(name for name, p in candidates.installed.items() if p.get("group", "runtime") != "closure")
    with tempfile.TemporaryDirectory(prefix="inspect-") as scratch:
        for name in planned:
            unpacked = extract(candidates, name, Path(scratch))
            for directory, subdirectories, files in os.walk(unpacked):
                # os.walk lists a link to a directory with the directories and never follows it.
                links = [name for name in subdirectories if Path(directory, name).is_symlink()]
                for file in (*files, *links):
                    source = Path(directory, file)
                    relative = source.relative_to(unpacked)
                    installed = root / relative
                    counts += 1
                    if source.is_symlink():
                        if not installed.is_symlink() or os.readlink(installed) != os.readlink(source):
                            changed.append(f"/{relative} ({name}, link)")
                    elif (installed.is_symlink() or not installed.is_file()
                            or installed.stat().st_size != source.stat().st_size
                            or installed.read_bytes() != source.read_bytes()):
                        changed.append(f"/{relative} ({name})")
                    elif stat.S_IMODE(installed.stat().st_mode) & 0o7555 != stat.S_IMODE(source.stat().st_mode) & 0o7555:
                        changed.append(f"/{relative} ({name}, mode)")
            subprocess.run(["rm", "-rf", str(unpacked)], check=True)
    report["candidate_files"] = counts
    require(not changed, f"{len(changed)} files differ from the set: " + ", ".join(sorted(changed)[:12]))
    return f"all {counts} files and links of the {len(planned)} required packages carry the set's bytes and modes"


def mtree_digests(root: Path, package: str) -> dict[str, str]:
    """The sha256 the local pacman database recorded for each of PACKAGE's files at install."""
    entries = [e for e in (root / "var/lib/pacman/local").iterdir() if (e / "desc").is_file()
               and e.name.rsplit("-", 2)[0] == package]
    require(len(entries) == 1, f"{package} is not installed once")
    digests = {}
    for line in gzip.decompress((entries[0] / "mtree").read_bytes()).decode().splitlines():
        if not line.startswith("./") or "sha256digest=" not in line:
            continue
        path = line.split(" ", 1)[0][2:]
        digests[limine.unescape_mtree(path)] = re.search(r"sha256digest=([0-9a-f]{64})", line)[1]
    return digests


def check_package_mtrees(root: Path, candidates: Candidates) -> str:
    """The installed integrity references must come from the frozen archives."""
    versions = installed_versions(root)
    for name in sorted(candidates.installed):
        require(".MTREE" in candidates.listing(name), f"{name}: source package has no .MTREE")
        expected = candidates.member(name, ".MTREE")
        path = root / "var/lib/pacman/local" / f"{name}-{versions.get(name, '')}" / "mtree"
        require(path.is_file() and not path.is_symlink(), f"{name}: no installed mtree file")
        try:
            source, installed = gzip.decompress(expected), gzip.decompress(path.read_bytes())
        except (OSError, EOFError, zlib.error) as error:
            raise InspectionError(f"{name}: invalid compressed mtree") from error
        require(source.startswith(b"#mtree\n") and b"sha256digest=" in source,
                f"{name}: mtree has no file checksums")
        require(source == installed, f"{name}: installed mtree differs from its source package")
    return f"all {len(candidates.installed)} package mtree references match their frozen archives"


def check_supported_models(root: Path, candidates: Candidates, report: dict, policy: dict | None = None,
                           channel: str | None = None) -> str:
    """Every Mac the image admits has its Aurora device tree in stage 2. The
    trusted policy names them; the Aurora U-Boot ships no device trees. A
    looser channel also needs the trees of the Macs that have only qualified
    that far, which the tighter channels never offer."""
    policy = policy if policy is not None else candidate_set.load_policy()
    kernel_dtbs = {PurePosixPath(p).name for p in candidates.dtbs()}
    trees = candidate_set.device_trees(policy, channel)
    models = sorted(f"{tree}.dtb" for tree in trees)
    require(models, "the trust policy names no Mac")
    missing = [name for name in models if name not in kernel_dtbs]
    require(not missing, "the Aurora kernel lacks device trees for " + ", ".join(missing))
    report["supported_models"] = [name.removesuffix(".dtb") for name in models]
    return f"{len(models)} Macs: " + " ".join(name.removesuffix(".dtb") for name in models)


def check_limine(root: Path, candidates: Candidates, report: dict) -> str:
    sections = limine.validate_artifacts(root, KERNEL)
    release = candidates.kernel_release()
    require(sections[".linux"] == candidates.member(KERNEL, f"usr/lib/modules/{release}/vmlinuz"),
            "the UKI's kernel is not the set's")
    report["uki"] = {"release": release, "initramfs_bytes": len(sections[".initrd"]),
                     "cmdline": limine.uki_cmdline(sections)}
    return f"Limine at BOOTAA64.EFI boots omarchy_{KERNEL}.efi ({release}) with the set's kernel"


# The modules the kernel's display gate waits for before the root is up
# (omarchy-mac-boot 92-omarchy-mac-display-gate.conf). An image's initramfs is
# built away from the Mac, so autodetect cannot pick them: without the M4 PHY a
# J616s's first boot gave up on the gate and its external DCPs failed with -110.
DISPLAY_GATE_MODULES = ("phy-apple-t6040-usb2", "mux-apple-display-crossbar", "atc-t6050-dp", "phy-apple-atc",
                        "phy-apple-dptx")
MODULE_SUFFIX = re.compile(r"\.ko(\.(zst|xz|gz))?$")


def module_names(paths) -> set[str]:
    """Module names (dashes for underscores) of the .ko files among PATHS."""
    return {MODULE_SUFFIX.sub("", PurePosixPath(p).name).replace("_", "-")
            for p in paths if MODULE_SUFFIX.search(PurePosixPath(p).name)}


DISPLAY_GATE_DROPIN = "etc/mkinitcpio.conf.d/92-omarchy-mac-display-gate.conf"


def check_display_gate_modules(root: Path, candidates: Candidates) -> str:
    """With omarchy-mac-boot's display gate drop-in installed, every display gate
    module the set's kernel ships as a module is in the UKI's initramfs. An image
    without the drop-in (omarchy-mac-boot before omacom/omarchy-mac-pkgs#174) has
    no display gate to hold, and no lane's omarchy-mac-boot carries it yet."""
    dropin = root / DISPLAY_GATE_DROPIN
    if not dropin.exists() and not dropin.is_symlink():
        return "no display gate drop-in: the image's omarchy-mac-boot predates the display gate"
    shipped = module_names(candidates.listing(KERNEL)) & set(DISPLAY_GATE_MODULES)
    if not shipped:
        return "the kernel ships none of the display gate's modules"
    sections = limine.pe_sections(root / f"boot/efi/EFI/Linux/omarchy_{KERNEL}.efi")
    names = []
    for chunk in limine.initramfs_archives(sections.get(".initrd") or b""):
        names += [limine.unescape(n) for n in limine._bsdtar(chunk, "-t").decode(errors="replace").splitlines()]
    missing = sorted(shipped - module_names(names))
    require(not missing, "the UKI's initramfs lacks the display gate's " + ", ".join(missing)
            + " (omarchy-mac-boot 92-omarchy-mac-display-gate.conf)")
    return "the UKI's initramfs carries " + ", ".join(sorted(shipped))


def check_embedded_initramfs(root: Path, report: dict) -> str:
    sections = limine.pe_sections(root / f"boot/efi/EFI/Linux/omarchy_{KERNEL}.efi")
    count = limine.validate_initramfs(sections.get(".initrd") or b"")
    report["initramfs_members"] = count
    return f"{count} members, including the encryption and vendor firmware units and their activation links"


def plymouth_theme(config: bytes | None, defaults: bytes | None) -> str | None:
    """The theme plymouthd shows: [Daemon] Theme= in plymouthd.conf, else in the
    packaged defaults. A file naming two themes names none."""
    for text in (config, defaults):
        themes, section = set(), None
        for line in (text or b"").decode(errors="replace").splitlines():
            line = line.strip()
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1].strip()
            elif section == "Daemon" and "=" in line and line.split("=", 1)[0].strip() == "Theme":
                themes.add(line.split("=", 1)[1].strip())
        if themes:
            return themes.pop() if len(themes) == 1 else None
    return None


def optional_bytes(path: Path) -> bytes | None:
    return limine.regular(path) if path.exists() or path.is_symlink() else None


def check_boot_splash(root: Path, report: dict) -> str:
    """The encrypted Mac's unlock screen is Plymouth in the UKI's initramfs: the
    Omarchy theme, on a splash boot line that ignores the serial console."""
    theme = plymouth_theme(optional_bytes(root / PLYMOUTH_CONFIG), optional_bytes(root / PLYMOUTH_DEFAULTS))
    require(theme == PLYMOUTH_THEME, f"the image's Plymouth theme is {theme or 'unset'}, not {PLYMOUTH_THEME}")
    require((root / PLYMOUTH_THEME_FILE).is_file(), f"/{PLYMOUTH_THEME_FILE} is missing")
    sections = limine.pe_sections(root / f"boot/efi/EFI/Linux/omarchy_{KERNEL}.efi")
    words = sections.get(".cmdline", b"").rstrip(b"\0 \n").decode(errors="replace").split()
    missing = [word for word in SPLASH_WORDS if word not in words]
    require(not missing, "the UKI's command line lacks " + " ".join(missing))
    files = limine.initramfs_files(sections.get(".initrd") or b"",
                                   {PLYMOUTH_CONFIG, PLYMOUTH_DEFAULTS, PLYMOUTH_THEME_FILE})
    embedded = plymouth_theme(files.get(PLYMOUTH_CONFIG), files.get(PLYMOUTH_DEFAULTS))
    require(embedded == PLYMOUTH_THEME,
            f"the UKI's initramfs shows the {embedded or 'unset'} Plymouth theme, not {PLYMOUTH_THEME}")
    require(PLYMOUTH_THEME_FILE in files, f"the UKI's initramfs lacks /{PLYMOUTH_THEME_FILE}")
    report["plymouth_theme"] = embedded
    return f"Plymouth shows {PLYMOUTH_THEME} from the UKI's initramfs; the command line has " + " ".join(SPLASH_WORDS)


def is_subvolume(path: Path) -> bool:
    """A btrfs subvolume's root is inode 256 on a device of its own."""
    status = path.lstat()
    return stat.S_ISDIR(status.st_mode) and status.st_ino == 256 and status.st_dev != path.parent.lstat().st_dev


def check_snapshots(root: Path) -> str:
    """Snapper keeps its snapshots in a /.snapshots subvolume nested in @. A copy
    that flattened it leaves a plain directory, and snapper fails on the Mac."""
    snapshots = root / ".snapshots"
    queue = root / "var/lib/omarchy/image/deferred-steps"
    if snapshots.is_symlink() or snapshots.exists():
        require(snapshots.is_dir() and not snapshots.is_symlink(), "/.snapshots is not a directory")
        require(is_subvolume(snapshots), "/.snapshots is a plain directory, not a btrfs subvolume: the copy flattened it")
        require(not any(snapshots.iterdir()), "/.snapshots holds snapshots taken during the build")
        require((root / "etc/snapper/configs/root").is_file(), "/.snapshots has no snapper root configuration")
        return "/.snapshots is an empty btrfs subvolume under snapper's root configuration"
    steps = queue.read_text().split() if queue.is_file() and not queue.is_symlink() else []
    deferred = [step for step in steps if "snapshots" in PurePosixPath(step).name]
    require(deferred, "/.snapshots is missing and no deferred hardware step creates it")
    return f"/.snapshots is created on first boot by {deferred[0]}"


def check_maintenance(root: Path) -> str:
    owners = limine.local_owners(root)
    limine.validate_maintenance(root, owners)
    require(owners.get("usr/share/limine/BOOTAA64.EFI") == "limine", "BOOTAA64.EFI is not the limine package's")
    # limine is not in the set: its loader must be the bytes its pinned archive
    # installed (PROVENANCE traces that archive to the pinned database).
    recorded = mtree_digests(root, "limine").get("usr/share/limine/BOOTAA64.EFI")
    loader = hashlib.sha256(limine.regular(root / "usr/share/limine/BOOTAA64.EFI")).hexdigest()
    require(recorded == loader, "the installed Limine loader is not the one its package installed")
    return "the UKI rebuild, Limine redeploy and activation gate hooks come from their packages; Limine is its package's"


# The image's owner of its root-owned state; fixtures built unprivileged set their own.
OWNER_UID = 0


def root_owned(path: Path, mode: int) -> None:
    status = path.lstat()
    require(not stat.S_ISLNK(status.st_mode), f"{path} is a symlink")
    require(status.st_uid == OWNER_UID and status.st_gid == (0 if OWNER_UID == 0 else status.st_gid),
            f"{path} is not owned by root")
    require(stat.S_IMODE(status.st_mode) == mode, f"{path} is not mode {mode:o}")


def image_profile(profile: str, candidates: Candidates) -> str:
    """The profile the image records: lab, else test for a candidate-only set, else release."""
    if profile == "lab":
        return "lab"
    return "test" if candidates.summary.get("candidate_only") is True else "release"


def read_image_target(path: Path, known: tuple[str, ...] = TARGET_FIELDS) -> dict[str, str]:
    """KNOWN fields from a manifest read as the runtime reads it: comments and
    unknown keys ignored, any other line refused. Each known key appears once."""
    fields: dict[str, str] = {}
    # Lines end at a newline only, as the runtime's read -r splits them: a carriage
    # return stays in its value.
    with path.open(newline="") as stream:
        text = stream.read()
    for line in text.split("\n"):
        if not line or line.startswith("#"):
            continue
        require("=" in line, f"/var/lib/omarchy/image/target is malformed: {line}")
        key, value = line.split("=", 1)
        if key in known:
            require(key not in fields, f"/var/lib/omarchy/image/target names {key} twice")
            fields[key] = value
    missing = [key for key in known if key not in fields]
    if all(key in missing for key in IDENTITY_FIELDS):
        missing = [key for key in missing if key not in IDENTITY_FIELDS]
    require(not missing, f"/var/lib/omarchy/image/target does not record {', '.join(missing)}")
    return fields


def read_target_keys(path: Path) -> set[str]:
    return {line.split("=", 1)[0] for line in path.read_text().split("\n") if "=" in line and not line.startswith("#")}


def check_image_target(root: Path, candidates: Candidates, profile: str, report: dict) -> str:
    directory = root / "var/lib/omarchy/image"
    root_owned(directory, 0o755)
    path = directory / "target"
    require(path.is_file(), "/var/lib/omarchy/image/target is missing")
    root_owned(path, 0o644)
    known = candidates.target_fields()
    fields = read_image_target(path, known)
    require(fields["format"] == "1" and fields["platform"] == PLATFORM,
            f"/var/lib/omarchy/image/target does not name {PLATFORM}")
    if candidates.kind == "channel":
        require(not set(TARGET_FIELDS[2:4]) & set(read_target_keys(path)),
                "/var/lib/omarchy/image/target of a channel image names a candidate set")
    set_fields = candidates.target_set()
    name = next(iter(set_fields))
    require(CANDIDATE_SET_NAME.fullmatch(fields[name]) is not None
            and all(fields[key] == value for key, value in set_fields.items()),
            f"/var/lib/omarchy/image/target records another {candidates.kind} set")
    require(re.fullmatch(r"[0-9a-f]{40}", fields["builder_commit"]) is not None,
            "/var/lib/omarchy/image/target names no builder commit")
    require(fields["builder_tree_clean"] in ("true", "false"),
            "/var/lib/omarchy/image/target does not say whether the builder tree was clean")
    expected = image_profile(profile, candidates)
    require(fields["image_profile"] == expected, f"/var/lib/omarchy/image/target does not record the {expected} profile")
    report["image_target"] = {key: fields[key] for key in known
                              if key in fields and key not in ("format", "platform")}
    detail = (f"/var/lib/omarchy/image/target names {PLATFORM}, root-owned, {expected} image of "
              f"{fields[name]} from builder {fields['builder_commit'][:12]}")
    if "built" not in fields:
        return detail + ", built before images recorded their build identity"
    require(re.fullmatch(r"[0-9a-f]{64}", fields["package_set_sha256"]) is not None,
            "/var/lib/omarchy/image/target names no package set digest")
    require(build_time(fields["built"]), "/var/lib/omarchy/image/target names no UTC build time")
    return f"{detail}, package set {fields['package_set_sha256'][:12]}, built {fields['built']}"


def empty_marker(path: Path, what: str) -> None:
    require(path.is_file() and not path.is_symlink() and path.stat().st_size == 0, f"{what} is not armed")
    require(stat.S_IMODE(path.stat().st_mode) == 0o644, f"{what} is not mode 0644")


def check_first_boot(root: Path, report: dict) -> str:
    state = root / "var/lib/omarchy"
    empty_marker(state / "mac-first-boot/pending", "first boot")
    empty_marker(state / "provisioning/pending", "owner provisioning")
    gate = state / "limine.enabled"
    require(gate.is_file() and not gate.is_symlink(), "the Limine gate is missing")
    first_boot = limine.regular(root / "usr/lib/omarchy/mac-first-boot/omarchy-mac-first-boot").decode()
    steps = state / "mac-first-boot/deferred-steps"
    if f"'{LIMINE_STEP}'" in first_boot:
        require(steps.is_file() and not steps.is_symlink() and steps.read_text() == LIMINE_STEP + "\n",
                "deferred-steps is not the boot package's fresh-image contract")
        contract = "deferred-steps names the Limine leaf"
    else:
        require(not steps.exists(), "deferred-steps is written for a first boot that does not read it")
        contract = "no deferred-steps contract"
    for unit in ("omarchy-mac-first-boot.service", "omarchy-provision-owner.service"):
        require((root / "etc/systemd/system/multi-user.target.wants" / unit).is_symlink(), f"{unit} is not enabled")
    queue = state / "image/deferred-steps"
    if (root / "usr/bin/omarchy-provision-hardware").exists():
        require(queue.is_file() and (root / "etc/systemd/system/multi-user.target.wants/"
                                     "omarchy-provision-hardware.service").is_symlink(),
                "the runtime defers hardware setup but first boot has no queue to run")
        require(UNSIGNED_REPOSITORY_STEP not in queue.read_text().splitlines(),
                f"first boot would run {UNSIGNED_REPOSITORY_STEP}, which adds the unsigned [omarchy-aarch64]")
        report["hardware_setup"] = "deferred"
    else:
        require(not queue.exists(), "a hardware queue exists that this runtime never runs")
        report["hardware_setup"] = "build"
    return f"first boot and owner provisioning armed, Limine gate set, {contract}, hardware setup {report['hardware_setup']}"


def pacman_templates(root: Path, channel: str) -> tuple[str, Path, Path]:
    # The Apple template as build-mac-image picks it: the runtime's
    # aarch64-apple one, else omarchy-mac's, else an older runtime's
    # apple-silicon one, else an even older runtime's aarch64 one; and the
    # mirror list beside the runtime's aarch64-apple template, else its aarch64
    # one, per channel or single.
    runtime = root / "usr/share/omarchy/default/pacman"
    choices = (("the runtime's aarch64-apple", runtime / f"aarch64-apple/pacman-{channel}.conf"),
               ("omarchy-mac's apple-silicon", root / f"usr/share/omarchy-mac/pacman/pacman-{channel}.conf"),
               ("the runtime's apple-silicon", runtime / f"apple-silicon/pacman-{channel}.conf"),
               ("the runtime's aarch64", runtime / f"aarch64/pacman-{channel}.conf"))
    kind, template = next((choice for choice in choices if choice[1].is_file()), choices[-1])
    mirrorlist = next((path for path in (runtime / f"aarch64-apple/mirrorlist-{channel}",
                                         runtime / f"aarch64/mirrorlist-{channel}") if path.is_file()),
                      runtime / "mirrorlist-aarch64")
    return kind, template, mirrorlist


def check_pacman_config(root: Path, channel: str, candidates: Candidates, factory: Path | None = None,
                        report: dict | None = None) -> str:
    kind, template, mirrorlist = pacman_templates(root, channel)
    mirrors = "aarch64-apple" if mirrorlist.parent.name == "aarch64-apple" else "aarch64"
    require(template.is_file(), f"the image ships no Apple Silicon pacman configuration for {channel}")
    pinned = test_image_pin.pinned(candidates.summary)
    raw = limine.regular(template)
    drop_helper = root / "usr/bin/omarchy-mac-drop-asahi-alarm"
    drop_repositories: tuple[str, ...] = ()
    stripped_asahi = False
    if (candidates.drops_asahi_alarm() and drop_helper.is_file() and not drop_helper.is_symlink()
            and bool(drop_helper.stat().st_mode & stat.S_IXUSR)):
        drop_repositories = ("asahi-alarm",)
        stripped_asahi = test_image_pin.drop_repository(raw, "asahi-alarm") != raw
    hold = developer_hold.derive(candidates.summary,
                                 lambda name: developer_hold.parse_pkginfo(candidates.member(name, ".PKGINFO")),
                                 root / developer_hold.CHANNEL_DATABASE)
    config = (root / "etc/pacman.conf").read_bytes()
    require(config == test_image_pin.render(raw, pinned, drop_repositories, retained=hold.block if hold else b""),
            f"/etc/pacman.conf is not {kind} {channel} configuration"
            + (" without retired [asahi-alarm]" if stripped_asahi else "")
            + (" with the test image's pin" if pinned else "")
            + (" and the developer image's retention of its matched set" if hold else ""))
    require((root / "etc/pacman.d/mirrorlist").read_bytes() == limine.regular(mirrorlist),
            f"/etc/pacman.d/mirrorlist is not the runtime's {mirrors} {channel} mirror list")
    detail = (f"{kind} {channel} pacman.conf"
              + (" (retired [asahi-alarm] stripped)" if stripped_asahi else "")
              + f" and the runtime's {mirrors} mirror list"
              + (f"; test image pin: IgnorePkg = {' '.join(pinned)}" if pinned else ""))
    if hold is None:
        for tree, where in ((root, "the image"), (factory, "@factory")):
            if tree is not None:
                found = developer_hold_traces(tree)
                require(not found, f"{where} carries a developer hold without a developer set: " + ", ".join(found))
        return detail
    installed = installed_versions(root)
    unkept = [name for name in hold.held if installed.get(name) != candidates.packages[name]["version"]]
    require(not unkept, "the developer image keeps packages it does not install at the set's version: " + ", ".join(unkept))
    check_developer_hold(root, config, hold, "the image")
    if factory is not None:
        require((factory / "etc/pacman.conf").is_file() and not (factory / "etc/pacman.conf").is_symlink()
                and (factory / "etc/pacman.conf").read_bytes() == config,
                "@factory's /etc/pacman.conf is not the image's: a factory reset would drop the developer retention")
        check_developer_hold(factory, config, hold, "@factory")
        factory_database = factory / developer_hold.CHANNEL_DATABASE
        require(factory_database.is_file() and not factory_database.is_symlink()
                and factory_database.read_bytes() == (root / developer_hold.CHANNEL_DATABASE).read_bytes(),
                f"@factory's /{developer_hold.CHANNEL_DATABASE} is not the image's")
    if report is not None:
        report["developer_retention"] = hold.report()
    return (detail + f"; developer hold ({len(hold.held)} held, {len(hold.guarded)} guarded): "
            f"IgnorePkg = {' '.join(hold.held)}; guarded: {' '.join(hold.guarded) or 'none'}; "
            f"/{developer_hold.HOOK} runs /{developer_hold.GUARD} before any transaction that would change them")


def developer_hold_traces(tree: Path) -> list[str]:
    """Everything of a developer hold in TREE: its hook, its guard, or a hook named like it."""
    found = [f"/{rel}" for rel in (developer_hold.HOOK, developer_hold.GUARD_DIRECTORY) if os.path.lexists(tree / rel)]
    for directory in ("usr/share/libalpm/hooks", "etc/pacman.d/hooks"):
        found += [f"/{path.relative_to(tree)}" for path in sorted((tree / directory).glob("*omarchy-developer-hold*"))
                  if f"/{path.relative_to(tree)}" not in found]
    return found


def sealed_directories(tree: Path, rel: str, where: str) -> None:
    """Every directory from TREE down to REL that exists is a real directory, root-owned and writable by root
    alone, so no one else can replace, add or remove what is in it; the first one missing ends the walk."""
    parts = PurePosixPath(rel.strip("/")).parts
    for depth in range(len(parts) + 1):
        directory = tree.joinpath(*parts[:depth])
        name = "/" + "/".join(parts[:depth])
        if depth and not os.path.lexists(directory):
            return
        status = directory.lstat()
        require(stat.S_ISDIR(status.st_mode), f"{where}'s {name} is not a directory")
        require(status.st_uid == OWNER_UID and status.st_gid == (0 if OWNER_UID == 0 else status.st_gid),
                f"{where}'s {name} is not owned by root")
        require(not stat.S_IMODE(status.st_mode) & 0o022, f"{where}'s {name} is writable by others than root")


def check_developer_hold(tree: Path, config: bytes, hold, where: str) -> None:
    """DEVELOPER IMAGES ONLY: TREE carries the hold's hook and guard, byte for byte, root-owned, in root-owned
    directories only root can write and no link redirects, and no hook directory its pacman.conf (CONFIG) names
    masks the hook or could be made to."""
    for rel, data, mode in ((developer_hold.HOOK, hold.hook, 0o644), (developer_hold.GUARD, hold.guard, 0o755)):
        sealed_directories(tree, str(PurePosixPath(rel).parent), where)
        parts = PurePosixPath(rel).parts
        for depth in range(1, len(parts)):
            directory = tree.joinpath(*parts[:depth])
            require(directory.is_dir() and not directory.is_symlink(), f"{where}'s /{'/'.join(parts[:depth])} is not a directory")
        path = tree / rel
        require(path.is_file() and not path.is_symlink(), f"{where} has no developer hold /{rel}")
        root_owned(path, mode)
        require(path.read_bytes() == data, f"{where}'s /{rel} is not the developer hold the set and its channel make")
    guards = tree / developer_hold.GUARD_DIRECTORY
    root_owned(guards, 0o755)
    require(sorted(p.name for p in guards.iterdir()) == [PurePosixPath(developer_hold.GUARD).name],
            f"{where}'s /{developer_hold.GUARD_DIRECTORY} holds more than the guard")
    directories = [directory for line in map(str.strip, config.decode().splitlines())
                   if not line.startswith("#") and "=" in line and line.split("=", 1)[0].strip() == "HookDir"
                   for directory in line.split("=", 1)[1].split()] or [developer_hold.DEFAULT_HOOK_DIRECTORY]
    for directory in directories:
        sealed_directories(tree, directory, where)
        mask = tree / directory.strip("/") / developer_hold.HOOK_NAME
        require(not os.path.lexists(mask), f"{where}'s /{mask.relative_to(tree)} masks the developer hold")


# What a release lane's image records about where it came from (build-mac-image
# write_install_receipt), in this order: the image, the release it builds, its
# lane and catalog channel, the lane's install contract, and the build identity.
RECEIPT = "var/lib/omarchy/install-receipt"
RECEIPT_FIELDS = ("format", "image", "release_tag", "mac_revision", "lane", "catalog_channel", "omarchy_mirror",
                  "omarchy_runtime_package", "omarchy_settings_package", "omarchy_image_ref", "package_set_sha256",
                  "built")
EDGE_RUNTIME = ("omarchy-dev", "omarchy-settings-dev")


def servers(path: Path) -> list[str]:
    return [line.split("=", 1)[1].strip() for line in path.read_text().splitlines()
            if re.fullmatch(r"\s*Server\s*=.*", line)]


def section_servers(path: Path, section: str) -> list[str]:
    current, found = None, []
    for line in path.read_text().splitlines():
        if re.fullmatch(r"\[[^]]+\]", line.strip()):
            current = line.strip()[1:-1]
        elif current == section and re.fullmatch(r"\s*Server\s*=.*", line):
            found.append(line.split("=", 1)[1].strip())
    return found


def check_lane_channel(root: Path, lane: str, candidates: Candidates) -> str:
    """A release lane's image installs the clean runtime and names only its own repositories:
    nothing from edge, neither its -dev packages nor its servers."""
    for role in ("omarchy", "omarchy-settings"):
        require(candidates.roles.get(role) == role, f"the {lane} set fills {role} with {candidates.roles.get(role)}")
    stray = sorted(set(EDGE_RUNTIME) & set(installed_versions(root)))
    require(not stray, f"the {lane} image installs edge's {', '.join(stray)}")
    kind, template, mirrorlist = pacman_templates(root, lane)
    require(kind == "the runtime's aarch64-apple" and template.is_file() and mirrorlist.parent.name == "aarch64-apple",
            f"the runtime ships no Apple {lane} pacman configuration")
    for path in (root / "etc/pacman.conf", root / "etc/pacman.d/mirrorlist"):
        edge = [server for server in servers(path)
                if "/edge/" in server or server.startswith("https://arm-mirror.omarchy.org/")]
        require(not edge, f"/{path.relative_to(root)} names edge: {', '.join(edge)}")
    omarchy = section_servers(root / "etc/pacman.conf", "omarchy")
    require(omarchy and all(f"/{lane}/" in server for server in omarchy),
            f"/etc/pacman.conf's [omarchy] is not the {lane} repository: {', '.join(omarchy) or 'no server'}")
    mirrors = servers(root / "etc/pacman.d/mirrorlist")
    require(mirrors and all(server.startswith(f"https://arm-{lane}-mirror.omarchy.org/") for server in mirrors),
            f"/etc/pacman.d/mirrorlist is not the {lane} Arch Linux ARM mirror: {', '.join(mirrors) or 'no server'}")
    return f"the clean runtime and the runtime's aarch64-apple {lane} repositories ({', '.join(omarchy)}), nothing from edge"


def check_install_receipt(root: Path, lane: str, factory: Path | None, trust: Path, report: dict) -> str:
    path = root / RECEIPT
    require(path.is_file() and not path.is_symlink(), "the image carries no install receipt")
    root_owned(path, 0o644)
    lines = path.read_text().split("\n")
    require(lines[-1] == "" and [line.partition("=")[0] for line in lines[:-1]] == list(RECEIPT_FIELDS)
            and all("=" in line for line in lines[:-1]), "the install receipt is not format 1")
    receipt = dict(line.split("=", 1) for line in lines[:-1])
    require(receipt["format"] == "1", "the install receipt is not format 1")
    require(receipt["lane"] == lane and receipt["catalog_channel"] == lane, f"the install receipt is not for the {lane} lane")
    try:
        contract = channel_set.lane_inputs(lane, receipt["release_tag"], trust)
    except ValueError as error:
        raise InspectionError(f"the install receipt: {error}") from None
    require({"omarchy_" + key.removeprefix("OMARCHY_").lower(): value for key, value in contract.items()}
            == {key: receipt[key] for key in RECEIPT_FIELDS if key.startswith("omarchy_")},
            f"the install receipt does not name the {lane} lane's install contract")
    require(re.fullmatch(r"[1-9][0-9]{0,2}", receipt["mac_revision"]) is not None, "the install receipt names no Mac revision")
    target = read_image_target(root / "var/lib/omarchy/image/target", CHANNEL_TARGET_FIELDS)
    for key in IDENTITY_FIELDS:
        require(receipt[key] == target.get(key), f"the install receipt's {key} is not the image target's")
    image = (rf"omarchy-mac-{re.escape(channel_set.release_image_label(lane, receipt['release_tag']))}-r{receipt['mac_revision']}"
             rf"-[0-9]{{4}}\.[0-9]{{2}}\.[0-9]{{2}}-{receipt['package_set_sha256'][:12]}")
    require(re.fullmatch(image, receipt["image"]) is not None, f"the install receipt names another image: {receipt['image']}")
    if factory is not None:
        require((factory / RECEIPT).is_file() and (factory / RECEIPT).read_bytes() == path.read_bytes(),
                "@factory's install receipt is not the image's")
    report["install_receipt"] = receipt
    return f"{receipt['image']}, {receipt['release_tag']} revision {receipt['mac_revision']} on the {lane} lane"


def check_installed_system(root: Path, report: dict, candidates: Candidates) -> str:
    # A channel set's -dev desktop is its runtime, not a stray development package.
    verification = installed_system.verify(root, runtime_packages=candidates.runtime_names())
    report["installed_system"] = verification.checks
    require(not verification.failed, "installed-system checks failed: " + ", ".join(verification.failed))
    return f"{len(verification.checks)} installed-system checks"


MACOS_VM_PATHS = ("var/lib/omarchy/macos-vm", "etc/omarchy/macos-vm.enabled", "etc/pacman.d/omarchy-macos-vm.conf",
                  "usr/lib/omarchy-macos-vm", "usr/bin/omarchy-macos-vm", candidate_set.FIRST_BOOT_TRUST)


def macos_vm_traces(root: Path) -> list[str]:
    """Everything of the macOS VM stack in ROOT: its packages in the local database and its files."""
    found = [f"/{rel}" for rel in MACOS_VM_PATHS if os.path.lexists(root / rel)]
    found += [f"/{path.relative_to(root)}" for directory in ("usr/lib/systemd/system-preset", *UNIT_DIRECTORIES)
              for pattern in ("*omarchy-macos-vm*", "*.wants/*omarchy-macos-vm*", "*.requires/*omarchy-macos-vm*")
              for path in sorted((root / directory).glob(pattern))]
    local = root / "var/lib/pacman/local"
    if local.is_dir():
        found += [f"the installed {entry.name}" for entry in sorted(local.iterdir())
                  if entry.name.rsplit("-", 2)[0] in candidate_set.MACOS_VM_PACKAGES]
    return found


def unit_wants(root: Path, unit: str, where: str) -> list[str]:
    """The targets UNIT's [Install] section names in WantedBy=."""
    path = root / "usr/lib/systemd/system" / unit
    require(path.is_file() and not path.is_symlink(), f"{where}'s /usr/lib/systemd/system/{unit} is missing")
    section, wanted = None, []
    for line in path.read_text().splitlines():
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            section = line
        elif section == "[Install]" and line.startswith("WantedBy="):
            wanted += line.split("=", 1)[1].split()
    return wanted


def staged_tree(root: Path, stack: dict, candidates: Candidates, where: str) -> list[dict]:
    """The staged repository and its signatures in ROOT, held to the set: exactly the staged archives
    and the repository database with the set's bytes, root-owned and read-only to others."""
    repo, signatures = root / stack["staging_directory"], root / stack["signature_directory"]
    db = stack["repository_db"]
    expected = {candidates.packages[name]["filename"]: (candidates.packages[name]["sha256"],
                                                        candidates.packages[name]["signature_sha256"])
                for name in stack["staged_packages"]}
    expected[db["filename"]] = (db["sha256"], db["signature_sha256"])
    for directory in (root / candidate_set.MACOS_VM_STATE, repo, signatures):
        require(directory.is_dir() and not directory.is_symlink(), f"{where}'s /{directory.relative_to(root)} is missing")
        root_owned(directory, 0o755)
    for directory, names in ((repo, set(expected)), (signatures, {name + ".sig" for name in expected})):
        listed = {path.name for path in directory.iterdir()}
        require(listed == names, f"{where}'s /{directory.relative_to(root)} holds "
                + ", ".join(sorted(listed ^ names)) + " beyond or instead of the staged set")
    staged = []
    for filename, (sha256, signature_sha256) in sorted(expected.items()):
        for path, digest in ((repo / filename, sha256), (signatures / (filename + ".sig"), signature_sha256)):
            root_owned(path, 0o644)
            require(candidate_set.digest(path) == digest, f"{where}'s /{path.relative_to(root)} is not the set's")
        staged.append({"filename": filename, "sha256": sha256, "signature_sha256": signature_sha256})
    return staged


UNIT_DIRECTORIES = ("etc/systemd/system.control", "etc/systemd/system", "etc/systemd/system.attached",
                    "usr/local/lib/systemd/system", "usr/lib/systemd/system")


def shared_dropins(unit: str) -> list[str]:
    name, kind = unit.rsplit(".", 1)
    parts = name.split("-")
    return [f"{kind}.d"] + [f"{'-'.join(parts[:n])}-.{kind}.d" for n in range(1, len(parts))]


SHARED_DROPIN_KEYS = {"[Service]": {"TimeoutStopFailureMode": {"terminate", "abort", "kill"}}}


def shared_dropin_refusal(data: bytes) -> str | None:
    """Why the shared drop-in DATA might change what a unit runs, or None when every line is a comment, a
    blank, a section header or a KEY=VALUE of SHARED_DROPIN_KEYS. Anything else, unparseable included, is refused."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return "is not UTF-8 text"
    lines = text.split("\n")
    for number, raw in enumerate(lines, 1):
        if any(c != "\t" and unicodedata.category(c) in ("Cc", "Zl", "Zp") for c in raw):
            return f"has a control character on line {number}"
    section = None
    for number, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line
            if section not in SHARED_DROPIN_KEYS:
                return f"has a {section} section"
            continue
        key, equals, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if not equals or section is None or line.endswith("\\"):
            return f"has a line {number} that is not a [Service] KEY=VALUE"
        allowed = SHARED_DROPIN_KEYS[section]
        if key not in allowed:
            return f"sets {section} {key}=, beyond the keys known to leave what a unit runs alone ({', '.join(sorted(allowed))}=)"
        if value not in allowed[key]:
            return f"sets {section} {key}={value}, not one of {', '.join(sorted(allowed[key]))}"
    return None


def in_root(root: Path, rel: str) -> Path | None:
    """REL as the booted image resolves it, every link followed inside ROOT (an absolute target from ROOT,
    .. never above it): a path whose components are all real, or None when a link dangles or loops."""
    pending, resolved, hops = list(PurePosixPath(rel.lstrip("/")).parts), [], 0
    while pending:
        part = pending.pop(0)
        if part in ("/", "."):
            continue
        if part == "..":
            resolved = resolved[:-1]
            continue
        path = root.joinpath(*resolved, part)
        if path.is_symlink():
            hops += 1
            if hops > 40:
                return None
            target = PurePosixPath(os.readlink(path))
            if target.is_absolute():
                resolved = []
            pending = list(target.parts) + pending
        elif os.path.lexists(path):
            resolved.append(part)
        else:
            return None
    return root.joinpath(*resolved)


def first_boot_tree(root: Path, contract: dict, candidates: Candidates, where: str) -> dict:
    """The first-boot gate in ROOT, held to CONTRACT: the hook's setup unit as its archive ships it, the
    image's drop-in as the only drop-in that applies to it, and the verifier and sealed trust files with
    the bytes the build pinned, root-owned and writable by root alone, with the programs it runs."""
    unit = contract["unit"]
    path = root / candidate_set.SYSTEM_UNITS / unit
    require(path.is_file() and not path.is_symlink()
            and path.read_bytes() == candidates.member(candidate_set.MACOS_VM_HOOK, f"{candidate_set.SYSTEM_UNITS}/{unit}"),
            f"{where}'s /{candidate_set.SYSTEM_UNITS}/{unit}, which the first-boot gate's drop-in is for, is not the hook's")
    dropin = contract["drop_in"].lstrip("/")
    for directory in UNIT_DIRECTORIES:
        require(directory == candidate_set.SYSTEM_UNITS or not os.path.lexists(root / directory / unit),
                f"{where}'s /{directory}/{unit} overrides the hook's unit")
        own = root / directory / f"{unit}.d"
        require(f"{directory}/{unit}.d" == str(PurePosixPath(dropin).parent) or not os.path.lexists(own),
                f"{where}'s /{directory}/{unit}.d applies to {unit} beside the first-boot gate's drop-in")
        for name in shared_dropins(unit):
            shared = root / directory / name
            if not os.path.lexists(shared):
                continue
            require(shared.is_dir() and not shared.is_symlink(), f"{where}'s /{directory}/{name} is not a directory")
            for conf in sorted(shared.iterdir()):
                require(stat.S_ISREG(conf.lstat().st_mode),
                        f"{where}'s /{directory}/{name}/{conf.name} is not a regular file, so what it does to {unit} is unknown")
                require(conf.name != candidate_set.FIRST_BOOT_DROPIN,
                        f"{where}'s /{directory}/{name}/{conf.name} has the first-boot gate's drop-in name, so it would replace the gate for {unit}")
                refusal = shared_dropin_refusal(conf.read_bytes())
                require(refusal is None, f"{where}'s /{directory}/{name}/{conf.name} {refusal}, so it may change what {unit} runs")
    for relative, names in ((str(PurePosixPath(dropin).parent), {candidate_set.FIRST_BOOT_DROPIN}),
                            (candidate_set.FIRST_BOOT_TRUST,
                             {candidate_set.FIRST_BOOT_VERIFIER, *candidate_set.FIRST_BOOT_FILES})):
        directory = root / relative
        require(directory.is_dir() and not directory.is_symlink(), f"{where}'s /{relative} is missing")
        sealed_directories(root, relative, where)
        root_owned(directory, 0o755)
        listed = {entry.name for entry in directory.iterdir()}
        require(listed == names, f"{where}'s /{relative} holds " + ", ".join(sorted(listed ^ names))
                + " beyond or instead of the first-boot gate")
    for image_path, sha256 in sorted(contract["files"].items()):
        path = root / image_path.lstrip("/")
        root_owned(path, 0o755 if image_path == contract["verifier"] else 0o644)
        require(candidate_set.digest(path) == sha256, f"{where}'s {image_path} is not the first-boot gate the build pinned")
    require((root / dropin).read_text() == contract["drop_in_text"], f"{where}'s /{dropin} is not the first-boot gate's drop-in")
    for program in ("usr/bin/python3", "usr/bin/gpgv"):
        found = in_root(root, program)
        require(found is not None and found.is_file(), f"{where} has no /{program}, which the first-boot gate runs")
        require(stat.S_IMODE(found.stat().st_mode) & 0o111, f"{where}'s /{program}, which the first-boot gate runs, is not executable")
    result = candidate_set.run_verifier(root, contract, OWNER_UID)
    require(result.returncode == 0, f"the first-boot verifier refuses {where}: " + result.stderr.strip())
    return {"unit": unit, "drop_in": contract["drop_in"], "verifier": contract["verifier"],
            "files": dict(sorted(contract["files"].items()))}


def enabled_units(tree: Path, hook: str, candidates: Candidates, where: str) -> list[str]:
    """The units the hook's preset in TREE enables, each linked into every target it names, and no
    first-boot request or private repository baked in: only an installed Mac writes those."""
    preset = tree / candidate_set.MACOS_VM_PRESET
    require(preset.is_file() and not preset.is_symlink()
            and preset.read_bytes() == candidates.member(hook, candidate_set.MACOS_VM_PRESET),
            f"{where}'s /{candidate_set.MACOS_VM_PRESET} is not {hook}'s")
    units = [line.split()[1] for line in preset.read_text().splitlines()
             if len(line.split()) == 2 and line.split()[0] == "enable"]
    require(units, f"{where}'s /{candidate_set.MACOS_VM_PRESET} enables nothing")
    for unit in units:
        for directory in UNIT_DIRECTORIES[:-1]:
            require(not os.path.lexists(tree / directory / unit), f"{where}'s /{directory}/{unit} masks or overrides the hook's unit")
        wanted = unit_wants(tree, unit, where)
        require(wanted, f"{where}'s {unit} names no WantedBy= target")
        for target in wanted:
            link = tree / "etc/systemd/system" / f"{target}.wants" / unit
            require(link.is_symlink() and os.readlink(link) == f"/usr/lib/systemd/system/{unit}",
                    f"{where}'s {unit} is not enabled for {target} by its preset")
    for rel in ("etc/omarchy/macos-vm.enabled", "etc/pacman.d/omarchy-macos-vm.conf"):
        require(not os.path.lexists(tree / rel), f"{where} carries /{rel}, which only an installed Mac may write")
    return units


def check_macos_vm(root: Path, candidates: Candidates, factory: Path | None, report: dict) -> str:
    """DEVELOPER IMAGES ONLY: the macOS VM hook installed with its units enabled and the staged
    repository the set signed, in @ and @factory alike. Every other image carries none of it."""
    stack = candidates.summary.get("macos_vm")
    trust = candidates.summary.get("developer_trust")
    trees = [(root, "the image")] + ([(factory, "@factory")] if factory is not None else [])
    if stack is None:
        for tree, where in trees:
            found = macos_vm_traces(tree)
            require(not found, f"{where} carries the macOS VM stack without a developer set that declares it: "
                    + ", ".join(found[:8]))
        return "no macOS VM stack"
    require(candidates.kind == "candidate" and isinstance(trust, dict) and trust.get("developer_only") is True
            and trust.get("fingerprint") == candidates.summary["signer"]
            and trust["fingerprint"] not in candidate_set.PRODUCTION_FINGERPRINTS,
            "the macOS VM stack comes from a set without developer trust")
    require(stack["staging_directory"] == candidate_set.MACOS_VM_REPO
            and stack["signature_directory"] == candidate_set.MACOS_VM_SIGNATURES,
            "the macOS VM stack is staged somewhere first boot does not look")
    hook = candidate_set.MACOS_VM_HOOK
    require(stack["installed_packages"] == [hook], f"the macOS VM stack installs more than {hook}")
    contract = candidate_set.first_boot_contract(candidates.directory)
    held = [(enabled_units(tree, hook, candidates, where), staged_tree(tree, stack, candidates, where),
             first_boot_tree(tree, contract, candidates, where)) for tree, where in trees]
    units, _, gate = held[0]
    packages = lambda group: [{key: p[key] for key in ("name", "version", "filename", "sha256", "signature_sha256",
                                                       "source_repository", "source_commit")}
                              for p in candidates.summary["packages"] if p.get("group") == group]
    report["macos_vm"] = {"installed": packages("macos-vm"), "staged": packages("macos-vm-staged"),
                          "repository_db": dict(stack["repository_db"]), "staging_directory": stack["staging_directory"],
                          "units": units, "first_boot": gate}
    return (f"{hook} installed with {', '.join(units)} enabled; {len(stack['staged_packages'])} packages and "
            f"{stack['repository_db']['filename']} staged at /{stack['staging_directory']} as the set signed them; "
            f"{gate['unit']} verifies them first ({gate['drop_in']})")


def check_factory(factory: Path, root: Path, candidates: Candidates) -> str:
    sealed = factory / "var/lib/omarchy/factory-sealed"
    require(sealed.is_file() and not sealed.is_symlink(), "@factory is not sealed")
    body = sealed.read_text()
    require(body == "format=2\n" + "".join(f"{key}={value}\n" for key, value in candidates.target_set().items()),
            f"@factory records another {candidates.kind} set")
    for rel in ("var/lib/omarchy/mac-first-boot/pending", "var/lib/omarchy/mac-first-boot/deferred-steps",
                "var/lib/omarchy/provisioning/pending", "etc/pacman.d/gnupg", "boot/efi/omarchy/install.conf"):
        require(not (factory / rel).exists(), f"@factory carries /{rel}")
    for rel in ("var/lib/omarchy/image/target", "var/lib/omarchy/limine.enabled", "etc/default/limine"):
        require((factory / rel).is_file(), f"@factory lacks /{rel}")
    target = factory / "var/lib/omarchy/image/target"
    root_owned(target, 0o644)
    require(target.read_bytes() == (root / "var/lib/omarchy/image/target").read_bytes(),
            "@factory's image target is not the image's")
    return "sealed for the set, without fresh-image or owner state, keeping the image target and Limine setup"


def inspect(root: Path, candidates_dir: Path, channel: str, factory: Path | None = None,
            trust: Path = candidate_set.TRUST, profile: str = "release") -> dict:
    policy = candidate_set.load_policy(trust)
    candidates = Candidates(candidates_dir)
    report: dict = {
        "schema": 1,
        "kind": "apple-image-inspection",
        "set": candidates.summary["set"],
        "source_commit": candidates.summary["source_commit"],
        "signer": candidates.summary["signer"],
        **({"set_kind": "channel", "database_sha256": candidates.summary["database_sha256"]}
           if candidates.kind == "channel" else {}),
        **({"developer_trust": dict(candidates.summary["developer_trust"])}
           if candidates.summary.get("developer_trust") is not None else {}),
        "channel": channel,
        "checks": {},
    }
    checks = [
        ("candidate-versions", lambda: check_candidate_versions(root, candidates, report)),
        ("runtime-sources", lambda: check_runtime_sources(root, candidates, report)),
        ("boot-loader", lambda: check_boot_loader(candidates, policy)),
        ("minimum-versions", lambda: check_minimum_versions(root, policy, candidates.loader)),
        ("refused-packages", lambda: check_refused(root, policy, candidates.loader)),
        ("apple-packages", lambda: check_apple_packages(root, report)),
        ("installed-boot-payloads", lambda: check_installed_payloads(root, candidates)),
        ("candidate-files", lambda: check_candidate_files(root, candidates, report)),
        ("package-mtrees", lambda: check_package_mtrees(root, candidates)),
        ("m1n1-stage2", lambda: m1n1_stage2(root, candidates, report)),
        ("ctxr-uboot", lambda: check_ctxr_uboot(root, candidates)),
        ("aurora-device-trees", lambda: check_supported_models(root, candidates, report, policy, channel)),
        ("limine-uki", lambda: check_limine(root, candidates, report)),
        ("embedded-initramfs", lambda: check_embedded_initramfs(root, report)),
        ("display-gate-modules", lambda: check_display_gate_modules(root, candidates)),
        ("boot-splash", lambda: check_boot_splash(root, report)),
        ("boot-maintenance", lambda: check_maintenance(root)),
        ("image-target", lambda: check_image_target(root, candidates, profile, report)),
        ("first-boot", lambda: check_first_boot(root, report)),
        ("snapshots", lambda: check_snapshots(root)),
        ("pacman-config", lambda: check_pacman_config(root, channel, candidates, factory, report)),
        ("installed-system", lambda: check_installed_system(root, report, candidates)),
        ("speaker-routing", lambda: check_speaker_routing(root)),
        ("macos-vm", lambda: check_macos_vm(root, candidates, factory, report)),
    ]
    if channel != "edge":
        checks += [("lane-channel", lambda: check_lane_channel(root, channel, candidates)),
                   ("install-receipt", lambda: check_install_receipt(root, channel, factory, trust, report))]
    if factory is not None:
        checks.append(("factory", lambda: check_factory(factory, root, candidates)))
    for identifier, check in checks:
        try:
            detail = check()
            report["checks"][identifier] = {"result": "passed", "detail": detail}
        except (InspectionError, limine.ContractError, OSError, ValueError, KeyError, IndexError, TypeError,
                zlib.error, subprocess.CalledProcessError) as error:
            report["checks"][identifier] = {"result": "failed", "detail": str(error)}
    report["failed_checks"] = sorted(k for k, v in report["checks"].items() if v["result"] != "passed")
    report["result"] = "failed" if report["failed_checks"] else "passed"
    return report


def write_report(report: dict, path: Path) -> None:
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    tmp = path.with_name(path.name + ".partial")
    tmp.write_text(text)
    os.replace(tmp, path)
