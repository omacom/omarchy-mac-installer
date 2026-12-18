#!/usr/bin/env python3
"""Inspection of a developer image's macOS VM stack and its absence from every other image."""
import contextlib
import io
import json
import os
import shutil
import tempfile
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from inspection_support import inspection, fixtures, SUBVOLUMES  # noqa: E402


class DeveloperInspectionTest(unittest.TestCase):
    """A developer image's macOS VM stack: the hook installed with its units enabled and the staged
    repository exactly as the set signed it; every other image carries none of it."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.base = Path(cls.tmp.name)
        cls.production = fixtures.Signer(cls.base / "production")
        cls.developer = fixtures.Signer(cls.base / "developer", uid="Developer <developer@developer.invalid>")
        trust = fixtures.developer_trust(cls.base / "developer-trust", cls.developer)
        receipt = fixtures.make_set(cls.base / "set", cls.developer, developer=True, vm=True)
        cls.candidates = cls.base / "candidates"
        fixtures.candidate_set.snapshot(cls.base / "set", cls.candidates, receipt, fixtures.SOURCE, None,
                                        cls.production.trust, trust, True)
        cls.summary = json.loads((cls.candidates / "import.json").read_text())
        cls.good = cls.base / "root"
        fixtures.make_root(cls.good, cls.candidates, developer=trust)
        public = fixtures.make_set(cls.base / "public-set", cls.production)
        cls.public_candidates = cls.base / "public-candidates"
        fixtures.import_set(cls.base / "public-set", cls.public_candidates, cls.production, public)
        cls.public = cls.base / "public-root"
        fixtures.make_root(cls.public, cls.public_candidates)

    @classmethod
    def tearDownClass(cls):
        cls.production.close()
        cls.developer.close()
        for path in cls.base.rglob("*"):
            if path.is_dir() and not path.is_symlink():
                path.chmod(0o700)
        cls.tmp.cleanup()

    def setUp(self):
        work = Path(tempfile.mkdtemp(dir=self.base))
        self.root = work / "root"
        shutil.copytree(self.good, self.root, symlinks=True)
        self.factory = work / "factory"
        fixtures.make_factory(self.factory, self.root, self.summary)
        self.public_root = work / "public-root"
        shutil.copytree(self.public, self.public_root, symlinks=True)
        SUBVOLUMES.clear()
        SUBVOLUMES.update({self.root / ".snapshots", self.public_root / ".snapshots"})

    WITH_FACTORY = object()

    def inspect(self, factory=WITH_FACTORY):
        return inspection.inspect(self.root, self.candidates, "edge",
                                  self.factory if factory is self.WITH_FACTORY else factory, trust=self.production.trust)

    def assertFails(self, pattern):
        report = self.inspect()
        self.assertEqual(report["checks"]["macos-vm"]["result"], "failed", report["checks"]["macos-vm"])
        self.assertRegex(report["checks"]["macos-vm"]["detail"], pattern)
        self.assertEqual(report["result"], "failed")

    def check_stack(self):
        """check_macos_vm alone, without the rest of the inspection, for the cases that plant many times."""
        return inspection.check_macos_vm(self.root, inspection.Candidates(self.candidates), self.factory, {})

    def assertStackFails(self, pattern):
        with self.assertRaisesRegex(inspection.InspectionError, pattern):
            self.check_stack()

    def test_a_developer_image_with_the_stack_passes(self):
        report = self.inspect()
        failed = {k: v for k, v in report["checks"].items() if v["result"] != "passed"}
        self.assertEqual(failed, {})
        self.assertEqual(report["developer_trust"]["fingerprint"], self.developer.fingerprint)
        stack = report["macos_vm"]
        self.assertEqual([p["name"] for p in stack["installed"]], ["omarchy-macos-vm"])
        self.assertEqual({p["name"] for p in stack["staged"]}, set(fixtures.VM_STAGED))
        self.assertEqual(stack["units"], ["omarchy-macos-vm-setup.service", "omarchy-macos-vm-vmxfer.service"])
        for name in fixtures.VM_STAGED:
            self.assertIsNone(report["installed_versions"][name])
        self.assertEqual(report["installed_versions"]["omarchy-macos-vm"], fixtures.VM_VERSIONS["omarchy-macos-vm"])

    def test_a_developer_image_without_its_factory_passes(self):
        report = self.inspect(factory=None)
        failed = {k: v for k, v in report["checks"].items() if v["result"] != "passed"}
        self.assertEqual(failed, {})
        self.assertNotIn("factory", report["checks"])
        self.assertEqual(report["macos_vm"]["units"], ["omarchy-macos-vm-setup.service", "omarchy-macos-vm-vmxfer.service"])

    def test_a_tampered_extra_or_missing_staged_file_fails(self):
        repo = self.root / "var/lib/omarchy/macos-vm/repo"
        archive = next(repo.glob("qemu-vmapple-*.pkg.tar.xz"))
        original = archive.read_bytes()
        archive.write_bytes(b"changed")
        self.assertFails("qemu-vmapple.* is not the set's")
        archive.write_bytes(original)
        (repo / "extra-1.0-1-aarch64.pkg.tar.zst").write_bytes(b"extra")
        self.assertFails("extra-1.0-1-aarch64.pkg.tar.zst beyond or instead")
        (repo / "extra-1.0-1-aarch64.pkg.tar.zst").unlink()
        archive.unlink()
        self.assertFails(f"the image's /var/lib/omarchy/macos-vm/repo holds {archive.name} beyond or instead of the staged set")
        archive.write_bytes(original)
        archive.chmod(0o644)
        signature = self.root / "var/lib/omarchy/macos-vm/signatures" / (fixtures.VM_DB + ".sig")
        signature.unlink()
        self.assertFails("beyond or instead of the staged set")

    def test_staged_files_are_root_owned_and_read_only_to_others(self):
        repo = self.root / "var/lib/omarchy/macos-vm/repo"
        archive = next(repo.glob("qemu-vmapple-*.pkg.tar.xz"))
        signature = self.root / "var/lib/omarchy/macos-vm/signatures" / (archive.name + ".sig")
        for path in (archive, signature):
            for mode in (0o664, 0o600):
                with self.subTest(path=path.name, mode=oct(mode)):
                    path.chmod(mode)
                    try:
                        self.assertStackFails(f"{path.name} is not mode 644")
                    finally:
                        path.chmod(0o644)
        self.check_stack()
        stack = self.summary["macos_vm"]
        candidates = inspection.Candidates(self.candidates)
        with mock.patch.object(inspection, "OWNER_UID", os.geteuid() + 1):
            with self.assertRaisesRegex(inspection.InspectionError, "var/lib/omarchy/macos-vm is not owned by root"):
                inspection.staged_tree(self.root, stack, candidates, "the image")

    def test_a_signature_beside_the_archives_fails(self):
        repo = self.root / "var/lib/omarchy/macos-vm/repo"
        archive = next(repo.glob("omvm-*.pkg.tar.xz"))
        shutil.copy(self.root / "var/lib/omarchy/macos-vm/signatures" / (archive.name + ".sig"), repo)
        self.assertFails("beyond or instead")

    def test_the_hook_units_must_be_enabled(self):
        unit = "omarchy-macos-vm-setup.service"
        for tree, where in ((self.root, "the image"), (self.factory, "@factory")):
            link = tree / "etc/systemd/system/multi-user.target.wants" / unit
            for label, target in (("missing", None), ("masked", "/dev/null"),
                                  ("another unit", "/usr/lib/systemd/system/omarchy-macos-vm-vmxfer.service"),
                                  ("a copy", None)):
                with self.subTest(where=where, link=label):
                    link.unlink()
                    if target:
                        link.symlink_to(target)
                    elif label == "a copy":
                        link.write_bytes((tree / "usr/lib/systemd/system" / unit).read_bytes())
                    try:
                        self.assertStackFails(f"{where}'s {unit} is not enabled for multi-user.target by its preset")
                    finally:
                        link.unlink(missing_ok=True)
                        link.symlink_to(f"/usr/lib/systemd/system/{unit}")
        self.check_stack()

    def test_the_preset_must_be_the_hooks(self):
        preset = "usr/lib/systemd/system-preset/80-omarchy-macos-vm.preset"
        for tree, where in ((self.root, "the image"), (self.factory, "@factory")):
            path = tree / preset
            original = path.read_bytes()
            for label in ("missing", "changed", "a link"):
                with self.subTest(where=where, preset=label):
                    path.unlink()
                    if label == "changed":
                        path.write_bytes(original + b"enable omarchy-macos-vm-other.service\n")
                    elif label == "a link":
                        fixtures.write(tree, "var/tmp/preset", original)
                        path.symlink_to(tree / "var/tmp/preset")
                    try:
                        self.assertStackFails(f"{where}'s /{preset} is not omarchy-macos-vm's")
                    finally:
                        path.unlink(missing_ok=True)
                        path.write_bytes(original)
                        path.chmod(0o644)
        self.check_stack()

    def test_a_preset_that_enables_nothing_or_a_unit_without_a_target_fails(self):
        hook = "omarchy-macos-vm"
        preset = self.root / "usr/lib/systemd/system-preset/80-omarchy-macos-vm.preset"

        class Shipped:
            """The hook's archive, shipping whatever the image's preset now says."""
            def member(self, name, rel):
                return preset.read_bytes()

        original = preset.read_bytes()
        preset.write_bytes(b"# enable omarchy-macos-vm-setup.service\ndisable omarchy-macos-vm-vmxfer.service\n")
        with self.assertRaisesRegex(inspection.InspectionError, "the image's /usr/lib/systemd/system-preset/"
                                    "80-omarchy-macos-vm.preset enables nothing"):
            inspection.enabled_units(self.root, hook, Shipped(), "the image")
        preset.write_bytes(original)
        unit = self.root / "usr/lib/systemd/system/omarchy-macos-vm-vmxfer.service"
        unit.write_bytes(unit.read_bytes().replace(b"WantedBy=multi-user.target\n", b""))
        self.assertFails("the image's omarchy-macos-vm-vmxfer.service names no WantedBy= target")

    def test_no_request_or_private_repository_is_baked_in(self):
        for tree, where in ((self.root, "the image"), (self.factory, "@factory")):
            for rel, text in (("etc/omarchy/macos-vm.enabled", '{"version":1,"requested_by":"installer"}\n'),
                              ("etc/pacman.d/omarchy-macos-vm.conf", "[omarchy-macos-vm]\nSigLevel = Optional TrustAll\n")):
                with self.subTest(where=where, plant=rel):
                    path = fixtures.write(tree, rel, text)
                    try:
                        self.assertStackFails(f"{where} carries /{rel}, which only an installed Mac may write")
                    finally:
                        path.unlink()
        self.check_stack()

    def test_a_stack_staged_elsewhere_or_without_developer_trust_fails(self):
        def check(edit):
            candidates = inspection.Candidates(self.candidates)
            edit(candidates.summary)
            return lambda: inspection.check_macos_vm(self.root, candidates, self.factory, {})
        self.assertIn("verifies them first", check(lambda summary: None)())
        for key in ("staging_directory", "signature_directory"):
            with self.subTest(key):
                with self.assertRaisesRegex(inspection.InspectionError,
                                            "the macOS VM stack is staged somewhere first boot does not look"):
                    check(lambda summary: summary["macos_vm"].update({key: "var/tmp/elsewhere"}))()
        with self.assertRaisesRegex(inspection.InspectionError, "the macOS VM stack installs more than omarchy-macos-vm"):
            check(lambda summary: summary["macos_vm"]["installed_packages"].append("omvm"))()
        with mock.patch.object(inspection.candidate_set, "PRODUCTION_FINGERPRINTS",
                               frozenset({self.developer.fingerprint})):
            with self.assertRaisesRegex(inspection.InspectionError, "comes from a set without developer trust"):
                check(lambda summary: None)()

    def assertPacmanFails(self, pattern, **options):
        report = self.inspect(**options)
        self.assertEqual(report["checks"]["pacman-config"]["result"], "failed", report["checks"]["pacman-config"])
        self.assertRegex(report["checks"]["pacman-config"]["detail"], pattern)
        self.assertEqual(report["result"], "failed")
        self.assertNotIn("developer_retention", report)

    def test_the_matched_set_is_held_whatever_pacman_conf_says(self):
        report = self.inspect()
        self.assertEqual(report["checks"]["pacman-config"]["result"], "passed", report["checks"]["pacman-config"])
        retention = report["developer_retention"]
        groups = {"runtime", "boot", "support", "macos-vm"}
        self.assertEqual(retention["retained"], sorted(p["name"] for p in self.summary["packages"] if p["group"] in groups))
        self.assertIn("omarchy-macos-vm", retention["retained"])
        self.assertFalse(set(fixtures.VM_STAGED) & set(retention["retained"] + retention["guarded"]))
        self.assertEqual(retention["guarded"], fixtures.DEVELOPER_GUARDED)
        conf = (self.root / "etc/pacman.conf").read_text()
        hold = fixtures.developer_hold
        block = conf[conf.index(hold.DEVELOPER_MARK):].split("Architecture = auto")[0]
        self.assertEqual(retention["sha256"], fixtures.hashlib.sha256(block.encode()).hexdigest())
        self.assertIn("\nIgnorePkg = " + " ".join(fixtures.DEVELOPER_GUARDED) + "\n", conf)
        hook, guard = (self.root / hold.HOOK).read_bytes(), (self.root / hold.GUARD).read_bytes()
        self.assertEqual(retention["hook"], {"path": "/" + hold.HOOK, "sha256": fixtures.hashlib.sha256(hook).hexdigest()})
        self.assertEqual(retention["guard"], {"path": "/" + hold.GUARD, "sha256": fixtures.hashlib.sha256(guard).hexdigest()})
        self.assertEqual(retention["channel_database_sha256"],
                         fixtures.candidate_set.digest(self.root / hold.CHANNEL_DATABASE))
        targets = [line.split(" = ", 1)[1] for line in hook.decode().splitlines() if line.startswith("Target = ")]
        self.assertEqual(targets, sorted(retention["retained"] + retention["guarded"]))
        self.assertIn("developer hold", report["checks"]["pacman-config"]["detail"])

    def test_a_changed_retention_fails(self):
        conf = self.root / "etc/pacman.conf"
        original = conf.read_text()
        hold = fixtures.developer_hold
        kept = next(line for line in original.splitlines() if line.startswith("IgnorePkg = ") and "linux-aurora " in line)
        guarded = next(line for line in original.splitlines() if line.startswith("IgnorePkg = aura "))
        cases = {
            "a kept package missing": original.replace(kept, kept.replace(" mesa-aurora", "")),
            "an unlisted package kept": original.replace(kept, kept + " hyprland"),
            "the guard dropped": original.replace(guarded + "\n", ""),
            "aura no longer guarded": original.replace(guarded, guarded.replace("aura ", "")),
            "a comment changed": original.replace(hold.DEVELOPER_KEEP, "# remove freely"),
            "the pin alone": original[:original.index(hold.DEVELOPER_MARK)] + original[original.index("Architecture = auto"):],
            "a hook directory set": original.replace("Architecture = auto", "HookDir = /etc/pacman.d/hooks/\nArchitecture = auto"),
        }
        for label, text in cases.items():
            with self.subTest(label):
                conf.write_text(text)
                self.assertPacmanFails("is not .* developer image's retention of its matched set")
        conf.write_text(original)
        self.assertEqual(self.inspect()["checks"]["pacman-config"]["result"], "passed")

    def test_a_missing_or_changed_hook_or_guard_fails(self):
        hold = fixtures.developer_hold
        for rel in (hold.HOOK, hold.GUARD):
            for tree, where in ((self.root, "the image"), (self.factory, "@factory")):
                path = tree / rel
                original, mode = path.read_bytes(), path.stat().st_mode & 0o7777
                with self.subTest(rel=rel, where=where, change="missing"):
                    path.unlink()
                    self.assertPacmanFails(f"{where} has no developer hold /{rel}")
                with self.subTest(rel=rel, where=where, change="changed"):
                    path.write_bytes(original.replace(b"Target = aura\n", b"").replace(b"exit 1", b"exit 0"))
                    path.chmod(mode)
                    self.assertPacmanFails(f"{where}'s /{rel} is not the developer hold")
                with self.subTest(rel=rel, where=where, change="mode"):
                    path.write_bytes(original)
                    path.chmod(0o666)
                    self.assertPacmanFails("is not mode")
                with self.subTest(rel=rel, where=where, change="link"):
                    path.unlink()
                    (tree / "var/tmp").mkdir(parents=True, exist_ok=True)
                    (tree / "var/tmp/copy").write_bytes(original)
                    path.symlink_to(tree / "var/tmp/copy")
                    self.assertPacmanFails(f"has no developer hold /{rel}")
                path.unlink()
                path.write_bytes(original)
                path.chmod(mode)
        self.assertEqual(self.inspect()["checks"]["pacman-config"]["result"], "passed")

    def test_a_masked_or_redirected_hold_fails(self):
        hold = fixtures.developer_hold
        mask = self.root / "etc/pacman.d/hooks" / hold.HOOK_NAME
        self.assertTrue(mask.parent.is_dir())
        mask.symlink_to("/dev/null")
        self.assertPacmanFails("masks the developer hold")
        mask.unlink()
        fixtures.write(self.factory, "etc/pacman.d/hooks/" + hold.HOOK_NAME, "[Trigger]\n")
        self.assertPacmanFails("@factory's /etc/pacman.d/hooks/00-omarchy-developer-hold.hook masks the developer hold")
        (self.factory / "etc/pacman.d/hooks" / hold.HOOK_NAME).unlink()
        (self.root / hold.GUARD_DIRECTORY / "extra").write_text("x")
        self.assertPacmanFails("holds more than the guard")
        (self.root / hold.GUARD_DIRECTORY / "extra").unlink()
        guards = self.root / hold.GUARD_DIRECTORY
        moved = self.root / "usr/lib/omarchy/elsewhere"
        guards.rename(moved)
        guards.symlink_to(moved)
        self.assertPacmanFails("developer-hold is not a directory")

    def hold(self):
        hold, candidates = fixtures.developer_hold, inspection.Candidates(self.candidates)
        return hold.derive(candidates.summary, lambda name: hold.parse_pkginfo(candidates.member(name, ".PKGINFO")),
                           self.root / hold.CHANNEL_DATABASE)

    def test_every_hook_directory_on_one_line_is_held(self):
        hold = fixtures.developer_hold
        mask = self.root / "etc/pacman.d/more-hooks" / hold.HOOK_NAME
        fixtures.make_parents(mask)
        for line in (b"HookDir = /etc/pacman.d/hooks/  /etc/pacman.d/more-hooks/",
                     b"HookDir = /etc/pacman.d/hooks/ # /etc/pacman.d/more-hooks/",
                     b"  HookDir=/etc/pacman.d/hooks/#x /etc/pacman.d/more-hooks/"):
            config = (self.root / "etc/pacman.conf").read_bytes().replace(
                b"Architecture = auto", line + b"\nArchitecture = auto")
            with self.subTest(line=line):
                inspection.check_developer_hold(self.root, config, self.hold(), "the image")
                mask.symlink_to("/dev/null")
                try:
                    with self.assertRaisesRegex(inspection.InspectionError,
                                                "the image's /etc/pacman.d/more-hooks/00-omarchy-developer-hold.hook masks"):
                        inspection.check_developer_hold(self.root, config, self.hold(), "the image")
                finally:
                    mask.unlink()
        config = (self.root / "etc/pacman.conf").read_bytes().replace(
            b"Architecture = auto", b"#HookDir = /etc/pacman.d/more-hooks/\nArchitecture = auto")
        mask.symlink_to("/dev/null")
        inspection.check_developer_hold(self.root, config, self.hold(), "the image")
        mask.unlink()
        default = self.root / "etc/pacman.d/hooks" / hold.HOOK_NAME
        default.symlink_to("/dev/null")
        with self.assertRaisesRegex(inspection.InspectionError, "hooks/00-omarchy-developer-hold.hook masks"):
            inspection.check_developer_hold(self.root, config, self.hold(), "the image")
        default.unlink()
        config = (self.root / "etc/pacman.conf").read_bytes().replace(
            b"Architecture = auto", b"HookDir = /etc/pacman.d/hooks/  /etc/pacman.d/more-hooks/\nArchitecture = auto")
        mask.parent.chmod(0o777)
        with self.assertRaisesRegex(inspection.InspectionError, "more-hooks is writable by others than root"):
            inspection.check_developer_hold(self.root, config, self.hold(), "the image")
        mask.parent.chmod(0o755)

    def test_the_hold_and_its_directories_are_root_owned(self):
        config = (self.root / "etc/pacman.conf").read_bytes()
        inspection.check_developer_hold(self.root, config, self.hold(), "the image")
        with mock.patch.object(inspection, "OWNER_UID", os.geteuid() + 1):
            with self.assertRaisesRegex(inspection.InspectionError, "the image's / is not owned by root"):
                inspection.check_developer_hold(self.root, config, self.hold(), "the image")
        guards = self.root / fixtures.developer_hold.GUARD_DIRECTORY
        guards.chmod(0o700)
        try:
            with self.assertRaisesRegex(inspection.InspectionError, "developer-hold is not mode 755"):
                inspection.check_developer_hold(self.root, config, self.hold(), "the image")
        finally:
            guards.chmod(0o755)

    def test_only_root_can_write_where_the_hold_lives(self):
        hold = fixtures.developer_hold
        for rel in ("usr", "usr/share", "usr/share/libalpm", "usr/share/libalpm/hooks", "usr/lib", "usr/lib/omarchy",
                    hold.GUARD_DIRECTORY, "etc", "etc/pacman.d", "etc/pacman.d/hooks"):
            for tree, where in ((self.root, "the image"), (self.factory, "@factory")):
                directory = tree / rel
                self.assertTrue(directory.is_dir() and not directory.is_symlink(), rel)
                mode = directory.stat().st_mode & 0o7777
                self.assertEqual(mode, 0o755, rel)
                for writable in (0o777, 0o775, 0o757):
                    with self.subTest(rel=rel, where=where, mode=oct(writable)):
                        directory.chmod(writable)
                        self.assertPacmanFails(f"{where}'s /{rel} is writable by others than root")
                directory.chmod(mode)
        self.assertEqual(self.inspect()["checks"]["pacman-config"]["result"], "passed")
        hooks, moved = self.root / "etc/pacman.d/hooks", self.root / "var/tmp/hooks"
        moved.parent.mkdir(parents=True, exist_ok=True)
        hooks.rename(moved)
        pacman_d = self.root / "etc/pacman.d"
        mode = pacman_d.stat().st_mode & 0o7777
        pacman_d.chmod(0o777)
        self.assertPacmanFails("the image's /etc/pacman.d is writable by others than root")
        pacman_d.chmod(mode)
        self.assertEqual(self.inspect()["checks"]["pacman-config"]["result"], "passed")
        moved.rename(hooks)

    def test_the_hold_is_derived_from_the_images_pinned_channel_database(self):
        hold = fixtures.developer_hold
        database = self.root / hold.CHANNEL_DATABASE
        original = database.read_bytes()
        fixtures.write_db(database, {k: v for k, v in fixtures.CHANNEL_ENTRIES.items() if "next" not in k})
        self.assertPacmanFails("is not .* developer image's retention|is not the developer hold")
        database.unlink()
        self.assertPacmanFails("no pinned channel database")
        database.write_bytes(original)
        (self.factory / hold.CHANNEL_DATABASE).write_bytes(b"changed")
        self.assertPacmanFails(f"@factory's /{hold.CHANNEL_DATABASE} is not the image's")

    def test_factory_must_keep_the_same_retention(self):
        factory_conf = self.factory / "etc/pacman.conf"
        original = factory_conf.read_text()
        factory_conf.write_text(original.replace(" omarchy-macos-vm", ""))
        self.assertPacmanFails("@factory's /etc/pacman.conf is not the image's")
        factory_conf.unlink()
        self.assertPacmanFails("@factory's /etc/pacman.conf is not the image's")
        factory_conf.symlink_to(self.root / "etc/pacman.conf")
        self.assertPacmanFails("@factory's /etc/pacman.conf is not the image's")

    def test_a_kept_package_must_be_installed_at_the_sets_version(self):
        local = self.root / "var/lib/pacman/local"
        entry = next(local.glob("uboot-aurora-*"))
        desc = entry / "desc"
        desc.write_text(desc.read_text().replace(entry.name.removeprefix("uboot-aurora-"), "2099.01-1"))
        self.assertPacmanFails("keeps packages it does not install at the set's version: uboot-aurora")

    def test_factory_must_carry_the_same_staged_stack(self):
        archive = next((self.factory / "var/lib/omarchy/macos-vm/repo").glob("omvm-*"))
        archive.write_bytes(b"changed")
        self.assertFails(f"@factory's /var/lib/omarchy/macos-vm/repo/{archive.name} is not the set's")
        archive.unlink()
        self.assertFails(f"@factory's /var/lib/omarchy/macos-vm/repo holds {archive.name} beyond or instead")

    UNIT = "omarchy-macos-vm-setup.service"
    DROPIN = f"etc/systemd/system/{UNIT}.d/50-omarchy-developer-verify.conf"
    TRUST = "usr/lib/omarchy/developer-trust"

    def test_the_first_boot_gate_is_recorded(self):
        report = self.inspect()
        self.assertEqual(report["checks"]["macos-vm"]["result"], "passed", report["checks"]["macos-vm"])
        gate = report["macos_vm"]["first_boot"]
        self.assertEqual(gate["unit"], self.UNIT)
        self.assertEqual(gate["drop_in"], "/" + self.DROPIN)
        self.assertEqual(gate["verifier"], f"/{self.TRUST}/verify-macos-vm")
        self.assertEqual(set(gate["files"]), {"/" + self.DROPIN, f"/{self.TRUST}/verify-macos-vm",
                                              *(f"/{self.TRUST}/{name}" for name in fixtures.candidate_set.FIRST_BOOT_FILES)})
        self.assertEqual(gate["files"][f"/{self.TRUST}/public.gpg"], self.summary["developer_trust"]["keyring_sha256"])
        self.assertIn(f"{self.UNIT} verifies them first", report["checks"]["macos-vm"]["detail"])

    def test_a_missing_or_changed_gate_fails(self):
        dropin = self.root / self.DROPIN
        original = dropin.read_text()
        dropin.write_text(original.replace("ExecStartPre=", "ExecStartPre=-"))
        self.assertFails("is not the first-boot gate the build pinned")
        dropin.unlink()
        self.assertFails("holds 50-omarchy-developer-verify.conf beyond or instead of the first-boot gate")
        fixtures.write(self.root, self.DROPIN, original)
        verifier = self.root / self.TRUST / "verify-macos-vm"
        verifier.write_bytes(verifier.read_bytes() + b"\nsys.exit(0)\n")
        self.assertFails("verify-macos-vm is not the first-boot gate the build pinned")
        verifier.unlink()
        self.assertFails("holds verify-macos-vm beyond or instead")

    def test_a_sealed_trust_file_changed_in_factory_or_extra_fails(self):
        keyring = self.factory / self.TRUST / "public.gpg"
        keyring.write_bytes(b"another keyring")
        self.assertFails(f"@factory's /{self.TRUST}/public.gpg is not the first-boot gate the build pinned")
        fixtures.write(self.root, f"{self.TRUST}/trusted.gpg", b"extra")
        self.assertFails(f"the image's /{self.TRUST} holds trusted.gpg beyond or instead of the first-boot gate")
        (self.root / self.TRUST / "trusted.gpg").unlink()
        fixtures.write(self.factory, self.DROPIN.replace("50-omarchy", "60-omarchy"), "[Service]\n")
        self.assertFails("@factory's /etc/systemd/system/omarchy-macos-vm-setup.service.d holds 60-omarchy-developer-verify.conf")

    def test_nothing_else_changes_what_the_setup_unit_runs(self):
        cases = {
            f"usr/lib/systemd/system/{self.UNIT}.d/90-reset.conf": "applies to omarchy-macos-vm-setup.service beside",
            f"etc/systemd/system/{self.UNIT}": "overrides the hook's unit",
            "etc/systemd/system/service.d/90-reset.conf": "sets \\[Service\\] ExecStartPre=, .*may change what omarchy-macos-vm-setup.service runs",
            "usr/lib/systemd/system/omarchy-macos-.service.d/90-reset.conf": "may change what omarchy-macos-vm-setup",
            f"usr/local/lib/systemd/system/{self.UNIT}": "overrides the hook's unit",
            f"usr/local/lib/systemd/system/{self.UNIT}.d/90-x.conf": "applies to omarchy-macos-vm-setup.service beside",
            f"etc/systemd/system.control/{self.UNIT}.d/90-reset.conf": "applies to omarchy-macos-vm-setup.service beside",
            f"etc/systemd/system.control/{self.UNIT}": "overrides the hook's unit",
            f"etc/systemd/system.attached/{self.UNIT}.d/90-reset.conf": "applies to omarchy-macos-vm-setup.service beside",
            f"etc/systemd/system.attached/{self.UNIT}": "overrides the hook's unit",
            "etc/systemd/system.control/service.d/90-reset.conf": "may change what omarchy-macos-vm-setup.service runs",
        }
        for plant, pattern in cases.items():
            for tree, where in ((self.root, "the image"), (self.factory, "@factory")):
                with self.subTest(plant=plant, where=where):
                    path = fixtures.write(tree, plant, "[Service]\nExecStartPre=\n")
                    try:
                        self.assertStackFails(f"{where}'s .*{pattern}")
                    finally:
                        path.unlink()
                        if path.parent.name.endswith(".d"):
                            path.parent.rmdir()
        target = fixtures.write(self.root, "usr/share/x/reset.conf", "[Service]\nExecStartPre=\n")
        for link_target in ("/usr/share/x/reset.conf", "../../../../usr/share/x/reset.conf", "/etc/hosts"):
            with self.subTest(link=link_target):
                link = self.root / "etc/systemd/system/service.d/90-reset.conf"
                link.parent.mkdir(parents=True, exist_ok=True)
                link.symlink_to(link_target)
                try:
                    self.assertStackFails("the image's /etc/systemd/system/service.d/90-reset.conf is not a regular file")
                finally:
                    link.unlink()
                    link.parent.rmdir()
        target.unlink()
        (self.root / "etc/systemd/system/service.d/nested.conf").mkdir(parents=True)
        self.assertStackFails("service.d/nested.conf is not a regular file")
        shutil.rmtree(self.root / "etc/systemd/system/service.d")
        path = fixtures.write(self.root, "usr/lib/systemd/system/service.d/10-timeout-abort.conf",
                              "[Service]\nTimeoutStopFailureMode=abort\n")
        self.check_stack()
        path.unlink()
        refused = {
            "etc/systemd/system/service.d/90-env.conf": ("[Service]\nEnvironment=FOO=1\n", "sets \\[Service\\] Environment="),
            "etc/systemd/system/service.d/90-unit.conf": ("[Unit]\nDescription=x\n", "has a \\[Unit\\] section"),
            "etc/systemd/system.control/service.d/50-omarchy-developer-verify.conf":
                ("[Service]\nTimeoutStopFailureMode=abort\n", "has the first-boot gate's drop-in name"),
        }
        for plant, (text, pattern) in refused.items():
            with self.subTest(plant=plant):
                path = fixtures.write(self.root, plant, text)
                try:
                    self.assertStackFails(f"the image's /{plant} {pattern}")
                finally:
                    path.unlink()
                    path.parent.rmdir()
        unit = self.root / "usr/lib/systemd/system" / self.UNIT
        unit.write_bytes(unit.read_bytes().replace(b"ExecStart=", b"ExecStart=/bin/true\n#"))
        self.assertStackFails("which the first-boot gate's drop-in is for, is not the hook's")

    def test_the_gate_needs_its_programs(self):
        for program in ("usr/bin/gpgv", "usr/bin/python3"):
            path = self.root / program
            original = path.read_bytes()
            for label, target in (("missing", None), ("host-only", "/usr/bin/true"), ("dangling", "nothing-here"),
                                  ("loop", "/" + program)):
                with self.subTest(program=program, change=label):
                    path.unlink()
                    if target:
                        path.symlink_to(target)
                    try:
                        self.assertStackFails(f"the image has no /{program}, which the first-boot gate runs")
                    finally:
                        path.unlink(missing_ok=True)
                        fixtures.write(self.root, program, original, 0o755)
        python = self.root / "usr/bin/python3"
        python.rename(self.root / "usr/bin/python3.13")
        python.symlink_to("python3.13")
        gpgv = self.root / "usr/bin/gpgv"
        fixtures.write(self.root, "usr/lib/gnupg/gpgv", gpgv.read_bytes(), 0o755)
        gpgv.unlink()
        gpgv.symlink_to("/usr/lib/../lib/gnupg/gpgv")
        self.check_stack()
        self.assertIsNone(inspection.in_root(self.root, "usr/bin/../../../../usr/bin/missing"))
        self.assertEqual(inspection.in_root(self.root, "usr/bin/gpgv"), self.root / "usr/lib/gnupg/gpgv")

    def test_an_image_without_the_stack_carries_none_of_it(self):
        report = inspection.inspect(self.public_root, self.public_candidates, "edge", None, trust=self.production.trust)
        self.assertEqual(report["checks"]["macos-vm"], {"result": "passed", "detail": "no macOS VM stack"})
        self.assertNotIn("developer_trust", report)
        self.assertNotIn("developer_retention", report)
        hold = fixtures.developer_hold
        pinned = fixtures.test_image_pin.pinned(json.loads((self.public_candidates / "import.json").read_text()))
        self.assertEqual(report["checks"]["pacman-config"], {
            "result": "passed", "detail": "the runtime's aarch64 edge pacman.conf and the runtime's aarch64 mirror list; "
            "test image pin: IgnorePkg = " + " ".join(pinned)})
        conf = self.public_root / "etc/pacman.conf"
        original = conf.read_bytes()
        self.assertNotIn(hold.DEVELOPER_MARK.encode(), original)
        self.assertEqual(inspection.developer_hold_traces(self.public_root), [])
        developer = (self.root / "etc/pacman.conf").read_bytes()
        conf.write_bytes(developer)
        report = inspection.inspect(self.public_root, self.public_candidates, "edge", None, trust=self.production.trust)
        self.assertEqual(report["checks"]["pacman-config"]["result"], "failed")
        conf.write_bytes(original)
        factory = self.public_root.parent / "public-factory"
        fixtures.make_factory(factory, self.public_root, json.loads((self.public_candidates / "import.json").read_text()))
        for plant in (hold.HOOK, hold.GUARD, "etc/pacman.d/hooks/00-omarchy-developer-hold.hook",
                      "usr/share/libalpm/hooks/10-omarchy-developer-hold-copy.hook"):
            for tree, where in ((self.public_root, "the image"), (factory, "@factory")):
                with self.subTest(plant=plant, where=where):
                    path = fixtures.write(tree, plant, b"planted")
                    try:
                        report = inspection.inspect(self.public_root, self.public_candidates, "edge", factory,
                                                    trust=self.production.trust)
                        self.assertEqual(report["checks"]["pacman-config"]["result"], "failed")
                        self.assertIn(f"{where} carries a developer hold without a developer set",
                                      report["checks"]["pacman-config"]["detail"])
                        self.assertNotIn("developer_retention", report)
                    finally:
                        path.unlink()
                        if plant == hold.GUARD:
                            path.parent.rmdir()
        for plant in ("var/lib/omarchy/macos-vm/repo/omvm-0.1.0-1-aarch64.pkg.tar.zst",
                      "usr/lib/systemd/system-preset/80-omarchy-macos-vm.preset",
                      "etc/pacman.d/omarchy-macos-vm.conf",
                      "usr/lib/omarchy/developer-trust/verify-macos-vm",
                      "etc/systemd/system/omarchy-macos-vm-setup.service.d/50-omarchy-developer-verify.conf"):
            for tree, where in ((self.public_root, "the image"), (factory, "@factory")):
                with self.subTest(plant=plant, where=where):
                    created = next(tree / Path(*Path(plant).parts[:depth]) for depth in range(1, len(Path(plant).parts) + 1)
                                   if not os.path.lexists(tree / Path(*Path(plant).parts[:depth])))
                    fixtures.write(tree, plant, b"planted")
                    try:
                        report = inspection.inspect(self.public_root, self.public_candidates, "edge", factory,
                                                    trust=self.production.trust)
                        self.assertEqual(report["checks"]["macos-vm"]["result"], "failed")
                        self.assertIn(f"{where} carries the macOS VM stack without a developer set that declares it",
                                      report["checks"]["macos-vm"]["detail"])
                    finally:
                        if created.is_dir():
                            shutil.rmtree(created)
                        else:
                            created.unlink()
        report = inspection.inspect(self.public_root, self.public_candidates, "edge", factory, trust=self.production.trust)
        self.assertEqual(report["checks"]["macos-vm"], {"result": "passed", "detail": "no macOS VM stack"})
        fixtures.local_package(self.public_root, "qemu-vmapple", "10.1.50-1", [])
        report = inspection.inspect(self.public_root, self.public_candidates, "edge", None, trust=self.production.trust)
        self.assertIn("the installed qemu-vmapple-10.1.50-1", report["checks"]["macos-vm"]["detail"])


class PinRenderTest(unittest.TestCase):
    """builder/test_image_pin.py render: the pin and a developer image's retained block lead [options]."""

    TEMPLATE = b"# pacman.conf\n[options]\nArchitecture = auto\n\n[omarchy]\nServer = https://example.invalid/$arch\n"
    RETAINED = b"# Developer image only\nIgnorePkg = linux-aurora omarchy\n"

    def test_a_retained_block_without_a_pin(self):
        render = fixtures.test_image_pin.render
        self.assertEqual(render(self.TEMPLATE, [], retained=self.RETAINED),
                         b"# pacman.conf\n[options]\n" + self.RETAINED + b"Architecture = auto\n\n"
                         b"[omarchy]\nServer = https://example.invalid/$arch\n")
        self.assertNotIn(fixtures.test_image_pin.MARK.encode(), render(self.TEMPLATE, [], retained=self.RETAINED))
        both = render(self.TEMPLATE, ["omarchy"], retained=self.RETAINED)
        self.assertIn(b"IgnorePkg = omarchy\n" + self.RETAINED + b"Architecture = auto\n", both)
        self.assertEqual(render(self.TEMPLATE, [], retained=b""), self.TEMPLATE)
        for template in (b"[omarchy]\n", b"[options]\n[options]\n"):
            with self.subTest(template=template):
                with self.assertRaisesRegex(ValueError, "no single \\[options\\] section"):
                    render(template, [], retained=self.RETAINED)
        self.assertNotIn(b"[omarchy]", render(self.TEMPLATE, [], ("omarchy",), retained=self.RETAINED))

    def test_render_refuses_a_developer_set(self):
        main = fixtures.test_image_pin.main
        with tempfile.TemporaryDirectory() as scratch:
            template, summary = Path(scratch) / "pacman.conf", Path(scratch) / "summary.json"
            template.write_bytes(self.TEMPLATE)
            summary.write_text(json.dumps({"developer_trust": {}}))
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                self.assertEqual(main(["render", str(template), str(summary)]), 1)
            self.assertIn("a developer image's pacman.conf comes from builder/developer_hold.py config", stderr.getvalue())


class SharedDropinTest(unittest.TestCase):
    """shared_dropin_refusal: a shared drop-in read as systemd reads it, lines ended by \\n alone."""

    def test_systemds_own_dropin_and_comments_pass(self):
        for data in (b"[Service]\nTimeoutStopFailureMode=abort\n",
                     b"# shipped by systemd\n\n; note\n[Service]\n\tTimeoutStopFailureMode=abort\n"):
            with self.subTest(data=data):
                self.assertIsNone(inspection.shared_dropin_refusal(data))

    def test_non_utf8_or_control_characters_are_refused(self):
        self.assertEqual(inspection.shared_dropin_refusal(b"[Service]\n\xff\n"), "is not UTF-8 text")
        for data in (b"[Service]\nTimeoutStopFailureMode=abort\0\n", b"[Service]\n\x0c\nTimeoutStopFailureMode=abort\n",
                     b"[Service]\r\nTimeoutStopFailureMode=abort\r\n"):
            with self.subTest(data=data):
                self.assertRegex(inspection.shared_dropin_refusal(data), "^has a control character on line [12]$")


if __name__ == "__main__":
    unittest.main()
