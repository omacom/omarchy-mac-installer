#!/usr/bin/env python3
"""Developer images only: the hold of a developer image's matched set (builder/developer_hold.py). What it
holds and guards is derived from the set's own archives and the image's pinned channel database; its guard,
run for real, refuses whatever pacman hands it; the staged macOS VM packages never touch it; and no other
image has one."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fixtures  # noqa: E402

hold_module = fixtures.developer_hold
ROOT = fixtures.ROOT
TRUST = {"developer_only": True, "label": "omarchy-vm-beta-dev", "fingerprint": "D" * 40}
PKGINFO = {
    "omarchy": {"conflict": ["omarchy-dev"], "depend": ["omarchy-settings=4.0.0.r8271.g5b87312"]},
    "omarchy-settings": {"conflict": ["omarchy-settings-dev"], "provides": ["omarchy-security-functions"]},
    "omarchy-mac": {"conflict": ["omarchy-platform"], "provides": ["omarchy-platform"]},
    "omarchy-mac-boot": {"replaces": ["omarchy-apple-boot", "omarchy-first-boot"],
                         "conflict": ["omarchy-apple-boot", "omarchy-first-boot"],
                         "provides": ["omarchy-apple-boot", "omarchy-first-boot"]},
    "linux-aurora": {"conflict": ["linux-asahi"], "provides": ["WIREGUARD-MODULE", "linux-asahi=7.2.11.aurora14"]},
    "m1n1-aurora": {"replaces": ["aura", "m1n1-neo"], "conflict": ["m1n1", "aura", "m1n1-neo"],
                    "provides": ["m1n1=1.6.1.aurora22", "m1n1-neo=1.6.1.aurora22"]},
    "uboot-aurora": {"replaces": ["uboot-asahi-j700"], "conflict": ["uboot-asahi", "uboot-asahi-j700"],
                     "provides": ["uboot-asahi=2026.07.aurora6"]},
    "mesa-aurora": {"conflict": ["mesa"], "provides": ["mesa=1:26.3.0_devel.20261031.231483.a1969111475",
                                                       "opengl-driver", "libgbm.so=1-64"]},
    "vulkan-aurora": {"replaces": ["vulkan-asahi-aurora"], "conflict": ["vulkan-asahi", "vulkan-asahi-aurora"],
                      "provides": ["vulkan-asahi=1:26.3.0_devel.20261031.231483.a1969111475", "vulkan-driver"]},
    "omvm-uid1-provider": {"depend": ["linux-aurora=7.2.11.aurora14-1"]},
    "qemu-vmapple": {"depend": ["glib2", "pixman", "vulkan-icd-loader"]},
    "mesa-honeykrisp-vmapple": {"depend": ["libdrm", "llvm-libs", "spirv-tools"]},
    "omvm": {"depend": ["libvirt", "vulkan-driver", "hyprland", "qemu-vmapple", "mesa-honeykrisp-vmapple"],
             "provides": ["omvm-git"], "conflict": ["omvm-git"]},
}
VERSIONS = {"omarchy": "4.0.0.r8271.g5b87312-1", "omarchy-settings": "4.0.0.r8271.g5b87312-1",
            "omarchy-mac": "0.2.5-2", "omarchy-mac-boot": "20261124-1", "linux-aurora": "7.2.11.aurora14-1",
            "m1n1-aurora": "1.6.1.aurora22-1", "uboot-aurora": "2026.07.aurora6-1",
            "mesa-aurora": "1:26.3.0_devel.20261031.231483.a1969111475-1",
            "vulkan-aurora": "1:26.3.0_devel.20261031.231483.a1969111475-1", "hyprland": "0.52.0-1",
            "omarchy-macos-vm": "0.1.0-10",
            "qemu-vmapple": "11.1.50.r1b41f5f5-1", "mesa-honeykrisp-vmapple": "26.2.6-2", "omvm": "0.1.0.r200.c633dde-1",
            "omvm-uid1-provider": "0.1.0.r200.c633dde-1"}
GROUPS = {"omarchy": ("runtime", "commit"), "omarchy-settings": ("runtime", "commit"),
          "omarchy-mac": ("runtime", "platform " + "e" * 40), "omarchy-mac-boot": ("runtime", "platform " + "e" * 40),
          "linux-aurora": ("boot", "channel"), "m1n1-aurora": ("boot", "channel"), "uboot-aurora": ("boot", "channel"),
          "mesa-aurora": ("support", "channel"), "vulkan-aurora": ("support", "channel"),
          "hyprland": ("closure", "channel"), "omarchy-macos-vm": ("macos-vm", "macos-vm"),
          **{name: ("macos-vm-staged", "macos-vm") for name in fixtures.VM_STAGED}}
HELD = ["linux-aurora", "m1n1-aurora", "mesa-aurora", "omarchy", "omarchy-mac", "omarchy-mac-boot", "omarchy-macos-vm",
        "omarchy-settings", "uboot-aurora", "vulkan-aurora"]
GUARDED = ["aura", "linux-asahi", "m1n1", "m1n1-neo", "mesa", "omarchy-apple-boot", "omarchy-dev", "omarchy-first-boot",
           "omarchy-platform", "omarchy-settings-dev", "uboot-asahi", "uboot-asahi-j700", "vulkan-asahi",
           "vulkan-asahi-aurora"]
EDGE = {
    "aura-1.0.0b13.r20261118-1": "%NAME%\naura\n\n%VERSION%\n1.0.0b13.r20261118-1\n\n%REPLACES%\nm1n1-aurora\nm1n1-neo\n\n"
                                 "%CONFLICTS%\nm1n1\nm1n1-aurora\nm1n1-neo\nlinux-aurora<7.3.0\n\n"
                                 "%PROVIDES%\nm1n1=1.6.1.aurora23\nm1n1-aurora=1.6.1.aurora23\nm1n1-neo=1.6.1.aurora23\n\n",
    "linux-aurora-7.3.0.aurora1-1": "%NAME%\nlinux-aurora\n\n%VERSION%\n7.3.0.aurora1-1\n\n%CONFLICTS%\n"
                                    "mesa-aurora<1:26.3.0_devel.20261120.232519.fb3b11e121c\n"
                                    "vulkan-aurora<1:26.3.0_devel.20261120.232519.fb3b11e121c\n\n",
    "m1n1-aurora-1.6.1.aurora23-4": "%NAME%\nm1n1-aurora\n\n%VERSION%\n1.6.1.aurora23-4\n\n%CONFLICTS%\nlinux-aurora<7.2.11.aurora16\n\n",
    "omarchy-ane-0.5.14-1": "%NAME%\nomarchy-ane\n\n%VERSION%\n0.5.14-1\n\n%CONFLICTS%\nomarchy-mac-boot<20261004-2\n"
                            "omarchy-ane-dkms<0.5.6\n\n",
    "omarchy-dev-4.0.0.r8269.g94a8c3c-1": "%NAME%\nomarchy-dev\n\n%VERSION%\n4.0.0.r8269.g94a8c3c-1\n\n"
                                          "%CONFLICTS%\nomarchy\n\n%PROVIDES%\nomarchy\n\n",
    "omarchy-settings-dev-4.0.0.r8269.g94a8c3c-1": "%NAME%\nomarchy-settings-dev\n\n%VERSION%\n4.0.0.r8269.g94a8c3c-1\n\n"
                                                   "%CONFLICTS%\nomarchy-settings\n\n%PROVIDES%\nomarchy-settings\n"
                                                   "omarchy-security-functions\n\n",
    "aurora-touchid-rearm-20261120-1": "%NAME%\naurora-touchid-rearm\n\n%VERSION%\n20261120-1\n\n%DEPENDS%\npam\nsystemd\n\n",
    "linux-omarchy-7.3-78": "%NAME%\nlinux-omarchy\n\n%VERSION%\n7.3-78\n\n%PROVIDES%\nWIREGUARD-MODULE\n\n",
    "nvidia-utils-615.78.08-3": "%NAME%\nnvidia-utils\n\n%VERSION%\n615.78.08-3\n\n%PROVIDES%\nvulkan-driver\nopengl-driver\n\n",
}


def summary(**changes) -> dict:
    packages = [{"name": name, "version": VERSIONS[name], "group": group, "origin": origin}
                for name, (group, origin) in GROUPS.items()]
    return dict({"candidate_only": True, "kind": "candidate", "developer_trust": dict(TRUST), "packages": packages},
                **changes)


def fields(info=None):
    info = PKGINFO if info is None else info
    return lambda name: {"pkgname": [name], **info.get(name, {})}


class HoldTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.db = self.base / "omarchy.db"
        fixtures.write_db(self.db, EDGE)

    def tearDown(self):
        self.tmp.cleanup()

    def derive(self, set_summary=None, info=None, entries=None):
        db = self.db
        if entries is not None:
            db = self.base / "other.db"
            fixtures.write_db(db, entries)
        return hold_module.derive(summary() if set_summary is None else set_summary, fields(info), db)

    def test_holds_the_matched_set_and_guards_what_would_take_its_place(self):
        hold = self.derive()
        self.assertEqual(hold.held, HELD)
        self.assertEqual(hold.guarded, GUARDED)
        self.assertFalse(set(fixtures.VM_STAGED) & set(hold.targets))
        self.assertNotIn("hyprland", hold.targets)
        for name in ("omarchy-ane", "aurora-touchid-rearm", "linux-omarchy", "nvidia-utils"):
            self.assertNotIn(name, hold.targets)
        self.assertEqual(hold.channel_database_sha256, fixtures.candidate_set.digest(self.db))
        hook = hold.hook.decode()
        self.assertEqual([line[len("Target = "):] for line in hook.splitlines() if line.startswith("Target = ")],
                         sorted(HELD + GUARDED))
        self.assertEqual(hold.targets, sorted(HELD + GUARDED))

    def test_the_channel_adds_what_stands_in_for_the_set(self):
        bare = {name: {} for name in PKGINFO}
        self.assertEqual(self.derive(info=bare).guarded, ["aura", "omarchy-dev", "omarchy-settings-dev"])
        entries = dict(EDGE, **{
            "linux-aurora-next-7.4.0-1": "%NAME%\nlinux-aurora-next\n\n%VERSION%\n7.4.0-1\n\n%PROVIDES%\nlinux-asahi=7.4.0\n\n",
            "omarchy-ane-0.5.14-1": "%NAME%\nomarchy-ane\n\n%VERSION%\n0.5.14-1\n\n%CONFLICTS%\nomarchy-mac-boot<20261200-1\n\n",
            "boot-next-1-1": "%NAME%\nboot-next\n\n%VERSION%\n1-1\n\n%REPLACES%\nomarchy-mac-boot>20261124-1\n\n",
        })
        guarded = self.derive(entries=entries).guarded
        self.assertIn("linux-aurora-next", guarded)
        self.assertIn("omarchy-ane", guarded)
        self.assertNotIn("boot-next", guarded)

    def test_records_and_report_bind_every_byte(self):
        hold = self.derive()
        digest = hashlib.sha256
        self.assertEqual(hold.records(), "".join([
            f"developer_retained={' '.join(HELD)}\n", f"developer_guarded={' '.join(GUARDED)}\n",
            f"developer_retention_sha256={digest(hold.block).hexdigest()}\n",
            f"developer_hold_hook=/usr/share/libalpm/hooks/00-omarchy-developer-hold.hook|{digest(hold.hook).hexdigest()}\n",
            f"developer_hold_guard=/usr/lib/omarchy/developer-hold/omarchy-developer-hold|{digest(hold.guard).hexdigest()}\n",
            f"developer_hold_channel_database_sha256={hold.channel_database_sha256}\n"]))
        self.assertEqual(hold.report(), {
            "retained": HELD, "guarded": GUARDED, "sha256": digest(hold.block).hexdigest(),
            "hook": {"path": "/" + hold_module.HOOK, "sha256": digest(hold.hook).hexdigest()},
            "guard": {"path": "/" + hold_module.GUARD, "sha256": digest(hold.guard).hexdigest()},
            "channel_database_sha256": hold.channel_database_sha256})
        self.assertEqual(hold.block.decode(), "\n".join([
            hold_module.DEVELOPER_MARK, hold_module.DEVELOPER_REASON, hold_module.DEVELOPER_KEEP,
            "IgnorePkg = linux-aurora m1n1-aurora mesa-aurora omarchy-macos-vm uboot-aurora vulkan-aurora",
            hold_module.GUARD_REASON, "IgnorePkg = " + " ".join(GUARDED)]) + "\n")
        template = b"# pacman\n\n[options]\nArchitecture = auto\n\n[core]\nInclude = /etc/pacman.d/mirrorlist\n"
        rendered = hold_module.config(template, summary(), hold).decode()
        ignored = [name for line in rendered.splitlines() if line.startswith("IgnorePkg = ") for name in line.split()[2:]]
        self.assertEqual(sorted(ignored), hold.targets)

    def test_the_hook_runs_the_guard_before_any_change_to_a_target(self):
        hook = self.derive().hook.decode()
        sections = hook.split("[Action]\n")
        self.assertEqual(len(sections), 2)
        trigger, action = sections
        self.assertIn("[Trigger]\nOperation = Install\nOperation = Upgrade\nOperation = Remove\nType = Package\n", trigger)
        self.assertEqual(action, "Description = Holding this developer image's matched package set...\n"
                         "When = PreTransaction\nExec = /usr/lib/omarchy/developer-hold/omarchy-developer-hold\n"
                         "NeedsTargets\nAbortOnFail\n")
        self.assertTrue(all(line.startswith("#") or not line or "=" in line or line.startswith("[") or line in
                            ("NeedsTargets", "AbortOnFail") for line in hook.splitlines()))
        self.assertNotIn("HookDir", hook)

    def test_no_hold_outside_a_developer_set(self):
        missing = self.base / "missing.db"
        cases = {"test set": summary(developer_trust=None), "release set": summary(candidate_only=False),
                 "channel set": summary(kind="channel"),
                 "developer trust without developer_only": summary(developer_trust=dict(TRUST, developer_only=False)),
                 "developer_only as a string": summary(developer_trust=dict(TRUST, developer_only="true"))}
        for label, set_summary in cases.items():
            with self.subTest(label):
                self.assertIsNone(hold_module.derive(set_summary, fields(), missing))
                self.assertFalse(hold_module.developer_image(set_summary))

    def test_a_hold_is_derived_from_the_sets_archives_and_the_pinned_database(self):
        with self.assertRaisesRegex(ValueError, "is not linux-aurora's"):
            hold_module.derive(summary(), lambda name: {"pkgname": ["other"]}, self.db)
        for name in ("-omarchy-dev", ".omarchy-dev", "omarchy*dev", "omarchy/dev", "omärchy"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "invalid guarded package name"):
                self.derive(info=dict(PKGINFO, omarchy={"conflict": [name]}))
        with self.assertRaisesRegex(ValueError, "invalid package relation"):
            self.derive(info=dict(PKGINFO, omarchy={"conflict": [""]}))
        with self.assertRaisesRegex(ValueError, "single set"):
            self.derive(set_summary=summary(packages=[]))
        with self.assertRaisesRegex(ValueError, "no pinned channel database"):
            hold_module.derive(summary(), fields(), self.base / "missing.db")
        with self.assertRaisesRegex(ValueError, "unexpected member"):
            self.derive(entries={"../escape": "%NAME%\nx\n\n%VERSION%\n1-1\n\n"})
        with self.assertRaisesRegex(ValueError, "malformed"):
            self.derive(entries={"broken-1-1": "%NAME%\nbroken\n\n"})

    def test_guarded_names_follow_pacmans_name_rule(self):
        info = dict(PKGINFO, **{"linux-aurora": dict(PKGINFO["linux-aurora"], conflict=["linux-asahi", "WIREGUARD-DKMS"],
                                                      replaces=["Linux_Aurora+old@1.x"])})
        guarded = self.derive(info=info).guarded
        self.assertIn("WIREGUARD-DKMS", guarded)
        self.assertIn("Linux_Aurora+old@1.x", guarded)

    def closure_summary(self, **closure):
        """The set with CLOSURE ({name: version}) installed beside the held packages."""
        packages = summary()["packages"] + [{"name": name, "version": version, "group": "closure", "origin": "channel"}
                                            for name, version in closure.items()]
        return summary(packages=packages)

    def test_a_versioned_held_relation_never_guards_an_installed_closure_package_it_misses(self):
        set_summary = self.closure_summary(pipewire="1:1.2.7-1")
        for key, value in (("conflict", "pipewire<1.0"), ("conflict", "pipewire>=1:2"), ("replaces", "pipewire<1:1.0"),
                           ("conflict", "hyprland<0.50"), ("replaces", "hyprland>0.52.0-1")):
            with self.subTest(f"{key} {value}"):
                info = dict(PKGINFO, **{"linux-aurora": dict(PKGINFO["linux-aurora"],
                                                             **{key: PKGINFO["linux-aurora"].get(key, []) + [value]})})
                hold = self.derive(set_summary=set_summary, info=info)
                self.assertEqual((hold.held, hold.guarded), (HELD, GUARDED))
                self.assertNotIn(b"pipewire", hold.hook + hold.block + hold.guard)
        for key, value in (("replaces", "pipewire<1:1.3"), ("conflict", "hyprland=0.52.0-1")):
            with self.subTest(f"{key} {value}"):
                info = dict(PKGINFO, **{"linux-aurora": dict(PKGINFO["linux-aurora"],
                                                             **{key: PKGINFO["linux-aurora"].get(key, []) + [value]})})
                self.assertIn(hold_module.relation_name(value), self.derive(set_summary=set_summary, info=info).guarded)
        info = dict(PKGINFO, **{"linux-aurora": dict(PKGINFO["linux-aurora"], conflict=["linux-asahi", "jack2<1.0"])})
        self.assertIn("jack2", self.derive(set_summary=set_summary, info=info).guarded)

    def test_the_channels_build_of_a_closure_package_is_guarded_only_where_it_removes_a_held_one(self):
        info = dict(PKGINFO, **{"omarchy-mac-boot": dict(PKGINFO["omarchy-mac-boot"],
                                                         replaces=["omarchy-apple-boot", "omarchy-first-boot", "hypr-legacy"]),
                                "linux-aurora": dict(PKGINFO["linux-aurora"], conflict=["linux-asahi", "linux-next<2"])})

        base = sorted(GUARDED + ["hypr-legacy", "linux-next"])

        def guarded(desc):
            entries = dict(EDGE, **{"hyprland-0.53.0-1": "%NAME%\nhyprland\n\n%VERSION%\n0.53.0-1\n\n" + desc})
            return self.derive(info=info, entries=entries).guarded
        for desc in ("%PROVIDES%\nhypr-legacy\n\n", "%PROVIDES%\nlinux-next=3\n\n", "%PROVIDES%\nvulkan-driver\n\n",
                     "%CONFLICTS%\nlinux-aurora<7\n\n", "%REPLACES%\nlinux-aurora<7\n\n", "%CONFLICTS%\nopengl-driver>=1\n\n"):
            with self.subTest(desc=desc):
                self.assertEqual(guarded(desc), base)
        for desc in ("%PROVIDES%\nmesa\n\n", "%PROVIDES%\nlinux-next=1\n\n", "%CONFLICTS%\nmesa-aurora\n\n",
                     "%CONFLICTS%\nvulkan-driver\n\n", "%REPLACES%\nlinux-aurora\n\n"):
            with self.subTest(desc=desc):
                self.assertEqual(guarded(desc), sorted(base + ["hyprland"]))
        hold = self.derive()
        closure = {name for name, (group, _) in GROUPS.items() if group == "closure"}
        self.assertTrue(closure)
        self.assertFalse(closure & set(hold.guarded))

    def test_a_channel_conflict_meets_a_held_provision(self):
        def guarded(conflict):
            entries = dict(EDGE, **{"other-driver-1-1": f"%NAME%\nother-driver\n\n%VERSION%\n1-1\n\n%CONFLICTS%\n{conflict}\n\n"})
            return self.derive(entries=entries).guarded
        for conflict in ("vulkan-driver", "m1n1>=1.6", "libgbm.so=1-64", "omarchy-security-functions"):
            with self.subTest(conflict=conflict):
                self.assertIn("other-driver", guarded(conflict))
        for conflict in ("vulkan-driver>=1", "m1n1<1.6", "libgbm.so=1-65", "unrelated"):
            with self.subTest(conflict=conflict):
                self.assertNotIn("other-driver", guarded(conflict))

    def test_reads_the_channel_database_strictly(self):
        def database(members):
            path = self.base / "strict.db"
            with tarfile.open(path, "w:gz") as archive:
                for member, data in members:
                    info = tarfile.TarInfo(member)
                    if data is None:
                        info.type, info.linkname = tarfile.SYMTYPE, "../elsewhere"
                        archive.addfile(info)
                    else:
                        info.size = len(data)
                        archive.addfile(info, io.BytesIO(data))
            return path
        desc = b"%NAME%\naura\n\n%VERSION%\n1-1\n\n%PROVIDES%\nm1n1\n\n"
        entries = hold_module.read_database(database([("aura-1-1/desc", desc), ("aura-1-1/files", b"%FILES%\nusr/\n")]))
        self.assertEqual(entries, [{"NAME": ["aura"], "VERSION": ["1-1"], "PROVIDES": ["m1n1"]}])
        with self.assertRaisesRegex(ValueError, "names %VERSION% twice"):
            hold_module.read_database(database([("aura-1-1/desc", desc + b"%VERSION%\n2-1\n\n")]))
        with self.assertRaisesRegex(ValueError, "malformed /var/lib/pacman/sync/omarchy.db entry aura-1-1"):
            hold_module.read_database(database([("aura-1-1/desc", None)]))
        for member in ("aura-1-1/other", "a/b/desc", "./../desc"):
            with self.subTest(member=member), self.assertRaisesRegex(ValueError, "unexpected member"):
                hold_module.read_database(database([(member, desc)]))

    DESC = b"%NAME%\naura\n\n%VERSION%\n1-1\n\n"
    DIR = object()

    def plain_database(self, members, mode="w:gz"):
        """A database of ordinary members only: (name, bytes) is a regular file, (name, DIR) a directory."""
        path = self.base / "plain.db"
        with tarfile.open(path, mode) as archive:
            for member, data in members:
                info = tarfile.TarInfo(member)
                if data is self.DIR:
                    info.type, info.mode = tarfile.DIRTYPE, 0o755
                    archive.addfile(info)
                else:
                    info.size = len(data)
                    archive.addfile(info, io.BytesIO(data))
        return path

    def test_every_database_member_has_its_type(self):
        entries = hold_module.read_database(self.plain_database(
            [("aura-1-1/", self.DIR), ("aura-1-1/desc", self.DESC), ("aura-1-1/files", b"%FILES%\n")]))
        self.assertEqual(entries, [{"NAME": ["aura"], "VERSION": ["1-1"]}])
        cases = {
            "an entry that is a file": [("aura-1-1", b"x"), ("aura-1-1/desc", self.DESC)],
            "a files leaf that is a directory": [("aura-1-1/desc", self.DESC), ("aura-1-1/files/", self.DIR)],
            "a member listed twice": [("aura-1-1/desc", self.DESC), ("aura-1-1/desc", self.DESC)],
        }
        for case, members in cases.items():
            with self.subTest(case), self.assertRaisesRegex(ValueError, "unexpected member in /var/lib/pacman/sync"):
                hold_module.read_database(self.plain_database(members))
        with self.assertRaisesRegex(ValueError, "malformed /var/lib/pacman/sync/omarchy.db entry aura-1-1"):
            hold_module.read_database(self.plain_database([("aura-1-1/desc/", self.DIR)]))

    def test_every_database_entry_has_a_well_formed_desc(self):
        cases = {
            "no desc": [("aura-1-1/", self.DIR), ("aura-1-1/files", b"%FILES%\n")],
            "an empty entry": [("aura-1-1/", self.DIR)],
            "no version": [("aura-1-1/desc", b"%NAME%\naura\n\n")],
            "two names": [("aura-1-1/desc", b"%NAME%\naura\nother\n\n%VERSION%\n1-1\n\n")],
            "not UTF-8": [("aura-1-1/desc", self.DESC + b"%DESC%\n\xff\n\n")],
        }
        for case, members in cases.items():
            with self.subTest(case), \
                    self.assertRaisesRegex(ValueError, "malformed /var/lib/pacman/sync/omarchy.db entry aura-1-1"):
                hold_module.read_database(self.plain_database(members))

    def test_an_unknown_desc_field_is_read_as_any_other(self):
        desc = b"stray\n%NAME%\naura\n\n%VERSION%\n1-1\n\n%XDATA%\npkgtype=pkg\n\n%FUTURE%\n\n"
        entries = hold_module.read_database(self.plain_database([("aura-1-1/desc", desc)]))
        self.assertEqual(entries, [{"NAME": ["aura"], "VERSION": ["1-1"], "XDATA": ["pkgtype=pkg"], "FUTURE": []}])

    def test_reads_every_compression_a_sync_database_carries(self):
        expected = [{"NAME": ["aura"], "VERSION": ["1-1"]}]
        garbage = self.base / "garbage.db"
        garbage.write_bytes(b"not an archive\n" * 64)
        with self.assertRaisesRegex(ValueError, "is not a repository database"):
            hold_module.read_database(garbage)
        for mode in ("w", "w:gz", "w:xz", "w:bz2"):
            with self.subTest(mode=mode):
                path = self.plain_database([("aura-1-1/", self.DIR), ("aura-1-1/desc", self.DESC)], mode)
                self.assertEqual(hold_module.read_database(path), expected)
        source = self.base / "source"
        (source / "aura-1-1").mkdir(parents=True)
        (source / "aura-1-1" / "desc").write_bytes(self.DESC)
        for flag in ("-z", "-J", "--zstd"):
            with self.subTest(flag=flag):
                path = self.base / f"bsdtar{flag}.db"
                made = subprocess.run(["bsdtar", flag, "-cf", str(path), "-C", str(source), "aura-1-1"],
                                      capture_output=True, env={**os.environ, "COPYFILE_DISABLE": "1"})
                if made.returncode != 0 and flag == "--zstd":
                    self.skipTest(f"this bsdtar writes no zstd: {made.stderr.decode().strip()}")
                self.assertEqual(made.returncode, 0, made.stderr)
                self.assertEqual(hold_module.read_database(path), expected)

    @unittest.skipUnless(sys.platform == "darwin", "only macOS bsdtar writes AppleDouble members through copyfile")
    def test_an_appledouble_member_is_a_real_member(self):
        source = self.base / "xattr"
        (source / "aura-1-1").mkdir(parents=True)
        (source / "aura-1-1" / "desc").write_bytes(self.DESC)
        for target in (source / "aura-1-1", source / "aura-1-1" / "desc"):
            subprocess.run(["xattr", "-w", "org.omarchy.test", "1", str(target)], check=True)
        environment = {key: value for key, value in os.environ.items() if key != "COPYFILE_DISABLE"}
        path = self.base / "appledouble.db"
        subprocess.run(["bsdtar", "-czf", str(path), "-C", str(source), "aura-1-1"], check=True, env=environment)
        with tarfile.open(path) as archive:
            names = archive.getnames()
        if "._aura-1-1" not in names:
            self.skipTest(f"this bsdtar wrote no AppleDouble member: {names}")
        with self.assertRaisesRegex(ValueError, r"unexpected member in /var/lib/pacman/sync/omarchy.db: \._aura-1-1"):
            hold_module.read_database(path)
        subprocess.run(["bsdtar", "-czf", str(path), "-C", str(source), "aura-1-1"], check=True,
                       env={**environment, "COPYFILE_DISABLE": "1"})
        with tarfile.open(path) as archive:
            self.assertEqual(archive.getnames(), ["aura-1-1", "aura-1-1/desc"])
        self.assertEqual(hold_module.read_database(path), [{"NAME": ["aura"], "VERSION": ["1-1"]}])

    def test_the_staged_stack_never_touches_the_hold(self):
        self.assertIsNotNone(self.derive())
        cases = {
            "named like a guarded package": (dict(GROUPS, aura=("macos-vm-staged", "macos-vm")),
                                             dict(PKGINFO, aura={}), "staged macOS VM package aura is held or guarded"),
            "conflicting with a held package": (GROUPS, dict(PKGINFO, omvm={"conflict": ["mesa-aurora"]}),
                                                "omvm conflicts with the held mesa-aurora"),
            "replacing a held package": (GROUPS, dict(PKGINFO, **{"qemu-vmapple": {"replaces": ["linux-aurora<8"]}}),
                                         "qemu-vmapple replaces the held linux-aurora"),
            "needing a newer m1n1": (GROUPS, dict(PKGINFO, **{"qemu-vmapple": {"depend": ["m1n1>=1.6.2"]}}),
                                     "depends on m1n1>=1.6.2, which the held set does not satisfy"),
            "needing a newer Mesa": (GROUPS, dict(PKGINFO, **{"mesa-honeykrisp-vmapple": {
                "depend": ["mesa-aurora>=1:26.3.0_devel.20261120.232519.fb3b11e121c"]}}), "which the held set does not satisfy"),
            "needing a guarded package": (GROUPS, dict(PKGINFO, omvm={"depend": ["aura"]}), "depends on the guarded aura"),
        }
        for label, (groups, info, message) in cases.items():
            with self.subTest(label):
                packages = [{"name": name, "version": VERSIONS.get(name, "1-1"), "group": group, "origin": origin}
                            for name, (group, origin) in groups.items()]
                with self.assertRaisesRegex(ValueError, message):
                    self.derive(set_summary=summary(packages=packages), info=info)
        self.assertIsNotNone(self.derive(info=dict(PKGINFO, omvm={"conflict": ["linux-aurora<7.0"]})))

    def test_an_installed_closure_package_satisfies_a_staged_dependency(self):
        info = dict(PKGINFO, omvm=dict(PKGINFO["omvm"], depend=PKGINFO["omvm"]["depend"] + ["vulkan-driver>=1"]))
        with self.assertRaisesRegex(ValueError, "depends on vulkan-driver>=1, which the held set does not satisfy"):
            self.derive(info=info)
        with_icd = self.closure_summary(**{"vulkan-icd": "1.4.0-1"})
        with self.assertRaisesRegex(ValueError, "depends on vulkan-driver>=1"):
            self.derive(set_summary=with_icd, info=info)
        hold = self.derive(set_summary=with_icd, info=dict(info, **{"vulkan-icd": {"provides": ["vulkan-driver=1.4"]}}))
        self.assertEqual((hold.held, hold.guarded), (HELD, GUARDED))
        with self.assertRaisesRegex(ValueError, "depends on vulkan-driver>=1"):
            self.derive(set_summary=with_icd, info=dict(info, **{"vulkan-icd": {"provides": ["vulkan-driver=0.9"]}}))
        info = dict(PKGINFO, omvm=dict(PKGINFO["omvm"], depend=["opengl-driver>=2"]))
        self.assertIsNotNone(self.derive(set_summary=self.closure_summary(**{"opengl-driver": "2.1-1"}), info=info))
        with self.assertRaisesRegex(ValueError, "the archive for opengl-driver is not opengl-driver's"):
            hold_module.derive(self.closure_summary(**{"opengl-driver": "2.1-1"}),
                               lambda name: {"pkgname": ["other" if name == "opengl-driver" else name],
                                             **info.get(name, {})}, self.db)

    def staged(self, name, **relations):
        """The set with the staged NAME's .PKGINFO given RELATIONS on top of its real ones."""
        info = {key: list(values) for key, values in PKGINFO.get(name, {}).items()}
        for key, values in relations.items():
            info.setdefault(key, []).extend(values)
        return self.derive(info=dict(PKGINFO, **{name: info}))

    def test_a_staged_conflict_meets_a_held_provision_as_libalpm_matches_it(self):
        cases = {"mesa": "mesa-aurora", "vulkan-driver": "vulkan-aurora", "m1n1": "m1n1-aurora",
                 "opengl-driver": "mesa-aurora", "linux-asahi>=7.2": "linux-aurora", "m1n1-neo=1.6.1.aurora22": "m1n1-aurora",
                 "libgbm.so=1-64": "mesa-aurora", "mesa<=1:26.3.0_devel.20261031.231483.a1969111475": "mesa-aurora",
                 "omarchy-platform": "omarchy-mac", "m1n1-aurora>=1.6.1": "m1n1-aurora"}
        for conflict, held in cases.items():
            for staged in ("omvm", "qemu-vmapple"):
                with self.subTest(staged=staged, conflict=conflict):
                    with self.assertRaisesRegex(ValueError, f"the staged macOS VM package {staged} conflicts with the "
                                                f"held {held} \\({conflict.replace('.', '[.]')}\\)"):
                        self.staged(staged, conflict=[conflict])

    def test_a_staged_provision_meets_a_held_conflict_as_libalpm_matches_it(self):
        cases = {"mesa": ("mesa-aurora", "mesa"), "linux-asahi": ("linux-aurora", "linux-asahi"),
                 "m1n1-neo": ("m1n1-aurora", "m1n1-neo"), "m1n1=1.7": ("m1n1-aurora", "m1n1"),
                 "uboot-asahi-j700": ("uboot-aurora", "uboot-asahi-j700"), "omarchy-dev": ("omarchy", "omarchy-dev")}
        for provision, (held, conflict) in cases.items():
            with self.subTest(provision=provision):
                with self.assertRaisesRegex(ValueError, f"the held {held} conflicts with the staged macOS VM package "
                                            f"omvm \\({conflict}\\)"):
                    self.staged("omvm", provides=[provision])

    def test_compatible_staged_relations_pass(self):
        cases = {
            "conflict m1n1<1.0": {"conflict": ["m1n1<1.0"]},
            "conflict m1n1>1.6.1.aurora22": {"conflict": ["m1n1>1.6.1.aurora22"]},
            "conflict mesa<1:26.3.0": {"conflict": ["mesa<1:26.3.0"]},
            "conflict linux-aurora>=7.3": {"conflict": ["linux-aurora>=7.3"]},
            "conflict opengl-driver>=1": {"conflict": ["opengl-driver>=1"]},
            "conflict vulkan-driver=1": {"conflict": ["vulkan-driver=1"]},
            "conflict omarchy-platform>0": {"conflict": ["omarchy-platform>0"]},
            "provides foo=1": {"provides": ["foo=1"]},
            "provides vulkan-driver": {"provides": ["vulkan-driver"]},
            "provides mesa-libgl": {"provides": ["mesa-libgl"]},
            "provides m1n1-tools=1.6.1": {"provides": ["m1n1-tools=1.6.1"]},
            "replaces m1n1-aurora<1.6": {"replaces": ["m1n1-aurora<1.6"]},
            "replaces m1n1": {"replaces": ["m1n1"]},
        }
        for label, relations in cases.items():
            with self.subTest(label):
                hold = self.staged("omvm", **relations)
                self.assertEqual((hold.held, hold.guarded), (HELD, GUARDED))
        info = dict(PKGINFO, **{"linux-aurora": dict(PKGINFO["linux-aurora"], conflict=["linux-asahi", "linux-next<2"])})
        info["omvm"] = dict(PKGINFO["omvm"], provides=["omvm-git", "linux-next=2", "linux-next"])
        self.assertIsNotNone(self.derive(info=info))
        info["omvm"] = dict(PKGINFO["omvm"], provides=["omvm-git", "linux-next=1.9"])
        with self.assertRaisesRegex(ValueError, r"the held linux-aurora conflicts with the staged macOS VM package omvm "
                                    r"\(linux-next<2\)"):
            self.derive(info=info)
        for conflict in ("omvm<0.1.0.r100", "omvm>=0.1.0"):
            info = dict(PKGINFO, **{"m1n1-aurora": dict(PKGINFO["m1n1-aurora"], conflict=[conflict])})
            with self.subTest(conflict=conflict), self.assertRaisesRegex(ValueError, "omvm is held or guarded"):
                self.derive(info=info)

    def test_depcmp_is_libalpms(self):
        answers = hold_module.provisions("m1n1-aurora", "1.6.1.aurora22-1", PKGINFO["m1n1-aurora"])
        self.assertEqual(answers, [("m1n1-aurora", "1.6.1.aurora22-1"), ("m1n1", "1.6.1.aurora22"),
                                   ("m1n1-neo", "1.6.1.aurora22")])
        depcmp = hold_module.depcmp
        for value in ("m1n1", "m1n1>=1.6.1", "m1n1=1.6.1.aurora22", "m1n1-aurora", "m1n1-aurora=1.6.1.aurora22-1",
                      "m1n1-aurora=1.6.1.aurora22", "m1n1-aurora<1.7"):
            self.assertTrue(depcmp(answers, value), value)
        for value in ("m1n1<1.0", "m1n1>1.6.1.aurora22", "m1n1-aurora=1.6.1.aurora22-2", "aura", "m1n1-aurora-x"):
            self.assertFalse(depcmp(answers, value), value)
        mesa = hold_module.provisions("mesa-aurora", VERSIONS["mesa-aurora"], PKGINFO["mesa-aurora"])
        self.assertIn(("opengl-driver", None), mesa)
        self.assertTrue(depcmp(mesa, "opengl-driver"))
        self.assertFalse(depcmp(mesa, "opengl-driver>=0"))
        self.assertTrue(depcmp(mesa, "libgbm.so>=1"))

    def test_relations_compare_as_libalpm_does(self):
        self.assertEqual(hold_module.relation("linux-aurora<7.3.0"), ("linux-aurora", "<", "7.3.0"))
        self.assertEqual(hold_module.relation("m1n1=1.6.1.aurora22"), ("m1n1", "=", "1.6.1.aurora22"))
        self.assertEqual(hold_module.relation("libgbm.so=1-64"), ("libgbm.so", "=", "1-64"))
        self.assertEqual(hold_module.relation("aura"), ("aura", None, None))
        satisfies = hold_module.satisfies
        self.assertTrue(satisfies("1.6.1.aurora22", ">=", "1.6.1"))
        self.assertFalse(satisfies("1.6.1.aurora22", ">=", "1.6.2"))
        self.assertTrue(satisfies("20261124-1", ">=", "20261004-2") and not satisfies("20261124-1", "<", "20261004-2"))
        self.assertTrue(satisfies("4.0.0.r8271.g5b87312-1", "=", "4.0.0.r8271.g5b87312"))
        self.assertFalse(satisfies(None, ">=", "1"))
        self.assertTrue(satisfies(None, None, None))
        self.assertFalse(satisfies("1:26.3.0_devel.20261031.231483.a1969111475-1", ">=",
                                   "1:26.3.0_devel.20261120.232519.fb3b11e121c"))


class GuardTest(unittest.TestCase):
    """The guard itself, run with bash as pacman runs it: whatever it is handed, it refuses."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.guard = Path(cls.tmp.name) / "omarchy-developer-hold"
        cls.guard.write_bytes(hold_module.render_guard(["linux-aurora", "m1n1-aurora", "omarchy"], ["aura", "mesa"]))
        cls.guard.chmod(0o755)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_guard(self, stdin: str, env=None):
        return subprocess.run([str(self.guard)], input=stdin, capture_output=True, text=True,
                              env={} if env is None else env)

    def test_syntax(self):
        subprocess.run(["bash", "-n", str(self.guard)], check=True)

    def test_refuses_held_and_guarded_targets_naming_each(self):
        run = self.run_guard("linux-aurora\naura\nm1n1-aurora\n")
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stdout, "")
        self.assertIn("omarchy developer image: refusing this transaction; no package has changed.", run.stderr)
        self.assertIn("\n  linux-aurora (held)\n  aura (replaces, conflicts with or stands in for a held package)\n"
                      "  m1n1-aurora (held)\n", run.stderr)
        self.assertIn("or pass pacman --ignore linux-aurora,m1n1-aurora,omarchy,aura,mesa\n", run.stderr)
        self.assertIn("/etc/pacman.conf.bak", run.stderr)

    def test_refuses_with_no_targets_and_with_unknown_ones(self):
        for stdin in ("", "\n\n", "unrelated\n", "omarchy\n" * 3):
            with self.subTest(stdin=stdin):
                run = self.run_guard(stdin)
                self.assertEqual(run.returncode, 1)
                self.assertIn("refusing this transaction", run.stderr)
        self.assertIn("(pacman named no package)", self.run_guard("").stderr)
        self.assertIn("unrelated (replaces", self.run_guard("unrelated\n").stderr)

    def test_needs_nothing_but_bash(self):
        run = self.run_guard("omarchy\n", env={})
        self.assertEqual(run.returncode, 1)
        self.assertIn("  omarchy (held)\n", run.stderr)
        self.assertNotIn("command not found", run.stderr)

    def test_names_are_plain_words(self):
        text = self.guard.read_text()
        self.assertIn("held=(linux-aurora m1n1-aurora omarchy)\nguarded=(aura mesa)\n", text)
        self.assertTrue(text.rstrip().endswith("exit 1"))
        self.assertNotIn("exit 0", text)


class InstallTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "root"
        for directory in ("usr/share/libalpm/hooks", "usr/lib/omarchy", "etc/pacman.d/hooks"):
            (self.root / directory).mkdir(parents=True)
        self.db = Path(self.tmp.name) / "omarchy.db"
        fixtures.write_db(self.db, EDGE)
        self.hold = hold_module.derive(summary(), fields(), self.db)

    def tearDown(self):
        self.tmp.cleanup()

    def test_seals_the_hook_and_guard(self):
        hold_module.install(self.hold, self.root)
        hook, guard = self.root / hold_module.HOOK, self.root / hold_module.GUARD
        self.assertEqual(hook.read_bytes(), self.hold.hook)
        self.assertEqual(guard.read_bytes(), self.hold.guard)
        self.assertEqual(hook.stat().st_mode & 0o7777, 0o644)
        self.assertEqual(guard.stat().st_mode & 0o7777, 0o755)
        self.assertEqual(guard.parent.stat().st_mode & 0o7777, 0o755)
        self.assertEqual(sorted(os.listdir(guard.parent)), ["omarchy-developer-hold"])
        with self.assertRaisesRegex(ValueError, "already carries a developer hold"):
            hold_module.install(self.hold, self.root)

    def test_refuses_a_mask_or_a_redirected_directory(self):
        (self.root / "etc/pacman.d/hooks" / hold_module.HOOK_NAME).symlink_to("/dev/null")
        with self.assertRaisesRegex(ValueError, "would mask the developer hold"):
            hold_module.install(self.hold, self.root)
        (self.root / "etc/pacman.d/hooks" / hold_module.HOOK_NAME).unlink()
        hooks = self.root / "usr/share/libalpm/hooks"
        hooks.rmdir()
        hooks.symlink_to(self.root / "etc/pacman.d/hooks")
        with self.assertRaisesRegex(ValueError, "is not a directory"):
            hold_module.install(self.hold, self.root)
        self.assertFalse(os.path.lexists(self.root / hold_module.GUARD_DIRECTORY))

    def contents(self):
        return sorted(str(path.relative_to(self.root)) for path in self.root.rglob("*"))

    def test_a_failed_install_leaves_nothing_behind(self):
        before = self.contents()
        real_write, real_rename = hold_module._write, os.rename

        def failing_write(path, data, mode):
            if path.name.startswith(f".{hold_module.HOOK_NAME}"):
                raise OSError("disk full")
            real_write(path, data, mode)

        def failing_rename(source, target):
            if Path(target) == self.root / hold_module.HOOK:
                raise OSError("rename failed")
            real_rename(source, target)
        for label, patch in (("hook write", mock.patch.object(hold_module, "_write", failing_write)),
                             ("hook rename", mock.patch.object(hold_module.os, "rename", failing_rename))):
            with self.subTest(label), patch, self.assertRaises(OSError):
                hold_module.install(self.hold, self.root)
            self.assertEqual(self.contents(), before)
        hold_module.install(self.hold, self.root)
        self.assertEqual((self.root / hold_module.HOOK).read_bytes(), self.hold.hook)
        self.assertEqual(sorted(os.listdir(self.root / "usr/lib/omarchy")), ["developer-hold"])
        self.assertEqual(os.listdir(self.root / "usr/share/libalpm/hooks"), [hold_module.HOOK_NAME])


class CommandTest(unittest.TestCase):
    """The commands build-mac-image runs, on archives: a developer set gets its hold, no other set any."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.base = Path(cls.tmp.name)
        cls.candidates = cls.base / "candidates"
        cls.candidates.mkdir()
        packages = []
        for name, (group, origin) in GROUPS.items():
            filename = f"{name}-{VERSIONS[name].replace(':', '.')}-aarch64.pkg.tar.xz"
            relations = [f"{key} = {value}" for key, values in PKGINFO.get(name, {}).items() if key != "depend"
                         for value in values]
            fixtures.write_archive(cls.candidates / filename, name, VERSIONS[name], {}, PKGINFO.get(name, {}).get("depend", []),
                                   relations=relations)
            packages.append({"name": name, "version": VERSIONS[name], "group": group, "origin": origin, "filename": filename})
        cls.developer = dict(summary(), packages=packages)
        cls.root = cls.base / "root"
        for directory in ("usr/share/libalpm/hooks", "usr/lib/omarchy", "var/lib/pacman/sync"):
            (cls.root / directory).mkdir(parents=True)
        fixtures.write_db(cls.root / hold_module.CHANNEL_DATABASE, EDGE)
        cls.template = cls.base / "pacman-edge.conf"
        cls.template.write_bytes(b"[options]\nArchitecture = auto\n\n[omarchy]\nServer = https://pkgs.omarchy.org/edge/$arch\n")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def command(self, script, *args):
        return subprocess.run([sys.executable, str(ROOT / "builder" / script), *map(str, args)], capture_output=True)

    def write_import(self, data):
        (self.candidates / "import.json").write_text(json.dumps(data))
        return self.candidates / "import.json"

    def test_a_developer_set(self):
        imported = self.write_import(self.developer)
        records = self.command("developer_hold.py", "records", imported, self.root)
        self.assertEqual(records.returncode, 0, records.stderr)
        hold = hold_module.imported(imported, self.root)[1]
        self.assertEqual(records.stdout.decode(), hold.records())
        self.assertEqual(hold.held, HELD)
        self.assertEqual(hold.guarded, GUARDED)
        config = self.command("developer_hold.py", "config", self.template, imported, self.root)
        self.assertEqual(config.returncode, 0, config.stderr)
        self.assertEqual(config.stdout, hold_module.config(self.template.read_bytes(), self.developer, hold))
        pin = self.command("test_image_pin.py", "render", self.template, imported)
        self.assertEqual(pin.returncode, 1)
        self.assertIn(b"developer_hold.py config", pin.stderr)
        root = self.base / "install-root"
        for directory in ("usr/share/libalpm/hooks", "usr/lib/omarchy", "var/lib/pacman/sync"):
            (root / directory).mkdir(parents=True)
        (root / hold_module.CHANNEL_DATABASE).write_bytes((self.root / hold_module.CHANNEL_DATABASE).read_bytes())
        install = self.command("developer_hold.py", "install", imported, root)
        self.assertEqual(install.returncode, 0, install.stderr)
        self.assertEqual(install.stdout, records.stdout)
        self.assertEqual((root / hold_module.HOOK).read_bytes(), hold.hook)
        again = self.command("developer_hold.py", "install", imported, root)
        self.assertEqual(again.returncode, 1)
        self.assertIn(b"already carries a developer hold", again.stderr)

    def test_config_drops_repositories(self):
        imported = self.write_import(self.developer)
        hold = hold_module.imported(imported, self.root)[1]
        config = self.command("developer_hold.py", "config", "--drop-repository", "omarchy", self.template, imported, self.root)
        self.assertEqual(config.returncode, 0, config.stderr)
        self.assertEqual(config.stdout, hold_module.config(self.template.read_bytes(), self.developer, hold, ("omarchy",)))
        self.assertNotIn(b"[omarchy]", config.stdout)
        self.assertIn(hold.block, config.stdout)

    def test_usage_exits_64(self):
        imported = self.write_import(self.developer)
        for args in ((), ("records",), ("records", imported), ("install", imported), ("config", self.template, imported),
                     ("config", "--drop-repository", self.template, imported, self.root), ("unknown", imported, self.root),
                     ("records", imported, self.root, "extra")):
            with self.subTest(args=args):
                run = self.command("developer_hold.py", *args)
                self.assertEqual(run.returncode, 64)
                self.assertEqual(run.stdout, b"")
                self.assertIn(b"developer_hold.py config TEMPLATE IMPORT_JSON ROOT", run.stderr)

    def test_no_other_set(self):
        for label, data in (("test set", dict(self.developer, developer_trust=None)),
                            ("release set", dict(self.developer, candidate_only=False, developer_trust=None))):
            with self.subTest(label):
                data = {k: v for k, v in data.items() if v is not None}
                imported = self.write_import(data)
                records = self.command("developer_hold.py", "records", imported, self.base / "nowhere")
                self.assertEqual((records.returncode, records.stdout), (0, b""), records.stderr)
                for args in (("install", imported, self.base / "nowhere"),
                             ("config", self.template, imported, self.base / "nowhere")):
                    run = self.command("developer_hold.py", *args)
                    self.assertEqual(run.returncode, 1)
                    self.assertIn(b"only a developer image", run.stderr)
                pin = self.command("test_image_pin.py", "render", self.template, imported)
                self.assertEqual(pin.returncode, 0, pin.stderr)
                self.assertEqual(pin.stdout, fixtures.test_image_pin.render(
                    self.template.read_bytes(), fixtures.test_image_pin.pinned(data)))


if __name__ == "__main__":
    unittest.main()
