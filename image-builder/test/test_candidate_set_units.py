#!/usr/bin/env python3
"""The importer's static systemd checks read unit files and unit trees the way systemd does: a line
continued across a comment line is one line, and a directory reached under several names (a linked
drop-in directory, an alias) gives entries under every name. Synthetic temp roots, no signing."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fixtures  # noqa: E402

c = fixtures.candidate_set

SETUP_SERVICE = "omarchy-macos-vm-setup.service"
SETUP_UNIT_PATH = f"{c.SYSTEM_UNITS}/{SETUP_SERVICE}"
SETUP_UNIT = (f"[Unit]\nDescription=setup\n\n[Service]\nType=oneshot\nExecStart={c.MACOS_VM_SETUP}\n\n"
              "[Install]\nWantedBy=multi-user.target\n").encode()
PLACEHOLDER_DROPIN = b"[Unit]\nDescription=placeholder drop-in\n"


def unit_with(service_lines):
    """A placeholder unit whose [Service] section is SERVICE_LINES."""
    return f"[Unit]\nDescription=placeholder\n\n[Service]\nType=oneshot\n{service_lines}\n".encode()


class RunsSetupContinuationTest(unittest.TestCase):
    """runs_setup joins continued lines as systemd does, skipping comment lines inside the join."""

    def test_an_exec_line_continued_across_a_comment_line_runs_the_setup(self):
        for comment in ("# a note", "; a note", "   # an indented note"):
            with self.subTest(comment=comment):
                data = unit_with(f"ExecStartPost=/usr/bin/env \\\n{comment}\n  {c.MACOS_VM_SETUP}")
                self.assertTrue(c.runs_setup(data))

    def test_an_exec_line_continued_across_several_comment_lines_runs_the_setup(self):
        data = unit_with(f"ExecStop=/usr/bin/env \\\n# one\n; two\n{c.MACOS_VM_SETUP}")
        self.assertTrue(c.runs_setup(data))

    def test_a_plain_continued_exec_line_runs_the_setup(self):
        self.assertTrue(c.runs_setup(unit_with(f"ExecStart=/usr/bin/env \\\n  {c.MACOS_VM_SETUP}")))

    def test_ordinary_lines_pass(self):
        for name, lines in {
            "comment": f"ExecStart=/usr/bin/true\n# {c.MACOS_VM_SETUP}",
            "continued_description_across_a_comment": f"ExecStart=/usr/bin/true\nX-Note=see \\\n# a note\n{c.MACOS_VM_SETUP}",
            "unit_name_through_systemctl": f"ExecStart=/usr/bin/systemctl start \\\n# a note\n{SETUP_SERVICE}",
            "comment_line_ending_the_file": "ExecStart=/usr/bin/true \\\n# a note",
        }.items():
            with self.subTest(name):
                self.assertFalse(c.runs_setup(unit_with(lines)))

    def test_another_unit_in_the_hook_continuing_across_a_comment_is_refused_by_name(self):
        path = f"{c.SYSTEM_UNITS}/omarchy-placeholder.service"
        entries = {SETUP_UNIT_PATH: ("file", SETUP_UNIT),
                   path: ("file", unit_with(f"ExecStartPost=/usr/bin/env \\\n# a note\n{c.MACOS_VM_SETUP}"))}
        with self.assertRaisesRegex(ValueError, rf"ships /{path}, which runs {c.MACOS_VM_SETUP} beside {SETUP_SERVICE}"):
            c.check_no_other_setup(entries, SETUP_SERVICE)


class SetupUnitByteOrderMarkTest(unittest.TestCase):
    def test_a_setup_unit_starting_with_a_byte_order_mark_is_refused_by_name(self):
        with self.assertRaisesRegex(ValueError, "the unit starts with a byte order mark"):
            c.check_setup_unit(b"\xef\xbb\xbf" + SETUP_UNIT, "the unit")

    def test_the_plain_setup_unit_passes(self):
        c.check_setup_unit(SETUP_UNIT, "the unit")


class InstalledUnitTreeAliasTest(unittest.TestCase):
    """installed_unit_entries and check_installed_setup on synthetic image roots."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "root"
        fixtures.write(self.root, SETUP_UNIT_PATH, SETUP_UNIT)

    def tearDown(self):
        self.tmp.cleanup()

    def link(self, relative, target):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, path)

    def test_a_linked_drop_in_directory_gives_entries_under_both_names(self):
        fixtures.write(self.root, "etc/systemd/system/omarchy-placeholder.service.d/note.conf", PLACEHOLDER_DROPIN)
        self.link(f"{SETUP_UNIT_PATH}.d", "/etc/systemd/system/omarchy-placeholder.service.d")
        entries = c.installed_unit_entries(self.root)
        self.assertEqual(entries["etc/systemd/system/omarchy-placeholder.service.d/note.conf"],
                         ("file", PLACEHOLDER_DROPIN))
        self.assertEqual(entries[f"{SETUP_UNIT_PATH}.d/note.conf"], ("file", PLACEHOLDER_DROPIN))

    def test_a_drop_in_of_the_setup_unit_through_a_linked_directory_is_refused_by_name(self):
        fixtures.write(self.root, "etc/systemd/system/omarchy-placeholder.service.d/note.conf", PLACEHOLDER_DROPIN)
        self.link(f"{SETUP_UNIT_PATH}.d", "../../../../etc/systemd/system/omarchy-placeholder.service.d")
        with self.assertRaisesRegex(ValueError, rf"the image has /{SETUP_UNIT_PATH}\.d/note\.conf, "
                                    rf"a drop-in of {SETUP_SERVICE} beside the first-boot gate"):
            c.check_installed_setup(self.root, SETUP_SERVICE)

    def test_a_linked_prefix_drop_in_directory_is_held_to_the_drop_in_keys(self):
        fixtures.write(self.root, "etc/systemd/system/omarchy-placeholder.service.d/env.conf",
                       b"[Service]\nEnvironment=PLACEHOLDER=1\n")
        self.link(f"{c.SYSTEM_UNITS}/omarchy-.service.d", "/etc/systemd/system/omarchy-placeholder.service.d")
        with self.assertRaisesRegex(ValueError, rf"the image has /{c.SYSTEM_UNITS}/omarchy-\.service\.d/env\.conf, "
                                    rf"a drop-in for {SETUP_SERVICE} that sets environment="):
            c.check_installed_setup(self.root, SETUP_SERVICE)

    def test_the_same_linked_directory_without_the_setup_units_name_passes(self):
        fixtures.write(self.root, "etc/systemd/system/omarchy-placeholder.service.d/note.conf", PLACEHOLDER_DROPIN)
        self.link(f"{c.SYSTEM_UNITS}/omarchy-other.service.d", "/etc/systemd/system/omarchy-placeholder.service.d")
        c.check_installed_setup(self.root, SETUP_SERVICE)

    def test_a_link_to_an_ancestor_directory_ends_the_walk_without_losing_siblings(self):
        fixtures.write(self.root, "etc/systemd/system/omarchy-placeholder.service.d/note.conf", PLACEHOLDER_DROPIN)
        self.link("etc/systemd/system/omarchy-placeholder.service.d/back", "..")
        self.link("etc/systemd/system/self.d", ".")
        entries = c.installed_unit_entries(self.root)
        self.assertIn("etc/systemd/system/omarchy-placeholder.service.d/note.conf", entries)
        self.assertEqual([path for path in entries if "/back/" in path or "/self.d/" in path], [])
        c.check_installed_setup(self.root, SETUP_SERVICE)

    def test_each_regular_file_is_read_once_whatever_names_reach_it(self):
        fixtures.write(self.root, "etc/systemd/system/omarchy-placeholder.service.d/note.conf", PLACEHOLDER_DROPIN)
        for name in ("one", "two", "three"):
            self.link(f"{c.SYSTEM_UNITS}/omarchy-{name}.service.d", "/etc/systemd/system/omarchy-placeholder.service.d")
        reads = []
        real = c.read_regular
        with mock.patch.object(c, "read_regular", side_effect=lambda path: reads.append(path) or real(path)):
            entries = c.installed_unit_entries(self.root)
        self.assertEqual(len([path for path in entries if path.endswith("/note.conf")]), 4)
        self.assertEqual(len(reads), len(set(reads)))

    def test_too_many_linked_directories_are_refused_by_name(self):
        fixtures.write(self.root, "etc/systemd/system/omarchy-placeholder.service.d/note.conf", PLACEHOLDER_DROPIN)
        for number in range(4):
            self.link(f"etc/systemd/system/omarchy-{number}.service.d", "omarchy-placeholder.service.d")
        with mock.patch.object(c, "MAX_UNIT_DIRECTORY_WALKS", 3):
            with self.assertRaisesRegex(ValueError, "the image links more than 3 systemd directories"):
                c.installed_unit_entries(self.root)


class InstalledUnitTreeUsrMergeTest(unittest.TestCase):
    """A usr-merged /lib/systemd is the vendor tree under its legacy name; every other alias is still its own tree."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "root"
        fixtures.write(self.root, SETUP_UNIT_PATH, SETUP_UNIT)

    def tearDown(self):
        self.tmp.cleanup()

    def link(self, relative, target):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, path)

    def test_a_usr_merged_lib_passes_and_is_walked_once_as_usr_lib(self):
        self.link("lib", "usr/lib")
        entries = c.installed_unit_entries(self.root)
        self.assertEqual(entries[SETUP_UNIT_PATH], ("file", SETUP_UNIT))
        self.assertEqual([path for path in entries if path.startswith("lib/")], [])
        c.check_installed_setup(self.root, SETUP_SERVICE)

    def test_a_lib_systemd_linked_to_usr_lib_systemd_passes(self):
        self.link("lib/systemd", "../usr/lib/systemd")
        c.check_installed_setup(self.root, SETUP_SERVICE)

    def test_a_copy_in_a_real_lib_systemd_is_still_refused_by_name(self):
        fixtures.write(self.root, f"lib/systemd/system/{SETUP_SERVICE}", SETUP_UNIT)
        with self.assertRaisesRegex(ValueError, rf"the image has /lib/systemd/system/{SETUP_SERVICE}, "
                                    rf"which overrides {SETUP_SERVICE}"):
            c.check_installed_setup(self.root, SETUP_SERVICE)

    def test_a_lib_systemd_linked_elsewhere_is_still_walked_under_its_own_name(self):
        fixtures.write(self.root, f"opt/vendor/systemd/system/{SETUP_SERVICE}", SETUP_UNIT)
        self.link("lib/systemd", "/opt/vendor/systemd")
        with self.assertRaisesRegex(ValueError, rf"the image has /lib/systemd/system/{SETUP_SERVICE}, "
                                    rf"which overrides {SETUP_SERVICE}"):
            c.check_installed_setup(self.root, SETUP_SERVICE)

    def test_a_usr_merged_image_still_refuses_a_copy_in_etc(self):
        self.link("lib", "usr/lib")
        fixtures.write(self.root, f"etc/systemd/system/{SETUP_SERVICE}", SETUP_UNIT)
        with self.assertRaisesRegex(ValueError, rf"the image has /etc/systemd/system/{SETUP_SERVICE}, "
                                    rf"which overrides {SETUP_SERVICE}"):
            c.check_installed_setup(self.root, SETUP_SERVICE)

    def test_a_usr_merged_image_still_refuses_a_vendor_drop_in_of_the_setup_unit(self):
        self.link("lib", "usr/lib")
        fixtures.write(self.root, f"{SETUP_UNIT_PATH}.d/note.conf", PLACEHOLDER_DROPIN)
        with self.assertRaisesRegex(ValueError, rf"the image has /{SETUP_UNIT_PATH}\.d/note\.conf, "
                                    rf"a drop-in of {SETUP_SERVICE} beside the first-boot gate"):
            c.check_installed_setup(self.root, SETUP_SERVICE)

    def test_a_usr_merged_image_does_not_mask_another_aliased_tree(self):
        self.link("lib", "usr/lib")
        fixtures.write(self.root, f"etc/systemd/system/{SETUP_SERVICE}.d/note.conf", PLACEHOLDER_DROPIN)
        self.link("run/systemd", "/etc/systemd")
        with self.assertRaisesRegex(ValueError, rf"the image has /run/systemd/system/{SETUP_SERVICE}\.d/note\.conf, "
                                    rf"a drop-in of {SETUP_SERVICE} beside the first-boot gate"):
            c.check_installed_setup(self.root, SETUP_SERVICE)


class ImageJoinTest(unittest.TestCase):
    """image_join keeps every join image-relative, the image root ('') included."""

    def test_a_name_in_the_image_root_is_the_name(self):
        self.assertEqual(c.image_join("", "x"), "x")

    def test_a_name_in_a_directory_is_joined_with_a_slash(self):
        self.assertEqual(c.image_join("etc/systemd", "x"), "etc/systemd/x")


class InstalledUnitTreeImageRootTest(unittest.TestCase):
    """A systemd tree path that resolves to the image root itself is walked inside the root only."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "root"
        fixtures.write(self.root, SETUP_UNIT_PATH, SETUP_UNIT)

    def tearDown(self):
        self.tmp.cleanup()

    def link(self, relative, target):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, path)

    def entries_inside_the_root(self):
        """installed_unit_entries(ROOT), failing (before any access) on a path outside the temp root."""
        inside, touched = str(self.root), []

        def guarded(real):
            def call(path, *args, **kwargs):
                text = os.fspath(path)
                touched.append(text)
                self.assertTrue(text == inside or text.startswith(inside + "/"), f"{text} is outside the image root")
                return real(path, *args, **kwargs)
            return call

        with mock.patch.object(c.os, "lstat", side_effect=guarded(os.lstat)), \
                mock.patch.object(c.os, "listdir", side_effect=guarded(os.listdir)), \
                mock.patch.object(c.os, "readlink", side_effect=guarded(os.readlink)), \
                mock.patch.object(c, "read_regular", side_effect=guarded(c.read_regular)):
            entries = c.installed_unit_entries(self.root)
        self.assertTrue(touched)
        self.assertEqual([path for path in entries if path.startswith("/") or not path], [])
        return entries

    def test_root_path_of_a_link_to_the_image_root_is_empty(self):
        self.link("etc/systemd", "/")
        self.assertEqual(c.root_path(self.root, "etc/systemd"), "")

    def test_a_systemd_tree_linked_to_the_image_root_stays_inside_the_root(self):
        self.link("etc/systemd", "/")
        entries = self.entries_inside_the_root()
        self.assertEqual(entries[SETUP_UNIT_PATH], ("file", SETUP_UNIT))

    def test_a_unit_directory_link_to_the_image_root_is_walked_once_and_stays_inside_the_root(self):
        fixtures.write(self.root, "etc/systemd/system/omarchy-placeholder.service.d/note.conf", PLACEHOLDER_DROPIN)
        self.link("etc/systemd/system/top", "/")
        self.link("etc/systemd/system/up", "../../..")
        entries = self.entries_inside_the_root()
        self.assertEqual(entries[SETUP_UNIT_PATH], ("file", SETUP_UNIT))
        self.assertIn("etc/systemd/system/omarchy-placeholder.service.d/note.conf", entries)
        for alias in ("top", "up"):
            self.assertEqual(entries[f"etc/systemd/system/{alias}/{SETUP_UNIT_PATH}"], ("file", SETUP_UNIT))
            self.assertEqual([path for path in entries if path.startswith(f"etc/systemd/system/{alias}/etc/systemd/system/")], [])
        self.assertEqual([path for path in entries if path.count("/top/") + path.count("/up/") > 1], [])


class SetupUnitLinkTest(unittest.TestCase):
    """check_no_other_setup lets unit aliases and dependency links start the setup unit and reads a
    linked .conf as the drop-in it is."""

    def entries(self, links, files=None):
        entries = {SETUP_UNIT_PATH: ("file", SETUP_UNIT), **(files or {})}
        entries.update({path: ("symlink", target) for path, target in links.items()})
        return entries

    def test_an_alias_of_the_setup_unit_passes(self):
        for target in (f"/{SETUP_UNIT_PATH}", f"../../../{SETUP_UNIT_PATH}"):
            with self.subTest(target=target):
                c.check_no_other_setup(self.entries({"etc/systemd/system/omarchy-macos-vm.service": target}),
                                       SETUP_SERVICE)

    def test_a_dependency_link_to_the_setup_unit_passes(self):
        for suffix in (".wants", ".requires", ".upholds"):
            for directory in (c.SYSTEM_UNITS, "etc/systemd/system"):
                with self.subTest(suffix=suffix, directory=directory):
                    c.check_no_other_setup(self.entries(
                        {f"{directory}/multi-user.target{suffix}/{SETUP_SERVICE}": f"/{SETUP_UNIT_PATH}"}), SETUP_SERVICE)

    def test_a_linked_shared_drop_in_to_an_ordinary_file_is_read_and_passes(self):
        note = "usr/share/omarchy-placeholder/note.conf"
        for directory in ("service.d", "omarchy-.service.d"):
            with self.subTest(directory=directory):
                entries = self.entries({f"{c.SYSTEM_UNITS}/{directory}/note.conf": f"/{note}"},
                                       {note: ("file", PLACEHOLDER_DROPIN)})
                with mock.patch.object(c, "runs_setup", wraps=c.runs_setup) as runs:
                    c.check_no_other_setup(entries, SETUP_SERVICE)
                runs.assert_called_once_with(PLACEHOLDER_DROPIN)

    def test_a_linked_shared_drop_in_resolving_to_the_setup_unit_is_read_as_running_the_setup(self):
        for directory in ("etc/systemd/system/service.d", f"{c.SYSTEM_UNITS}/omarchy-.service.d"):
            path = f"{directory}/setup.conf"
            with self.subTest(directory=directory):
                with self.assertRaisesRegex(ValueError, rf"ships /{path}, which runs {c.MACOS_VM_SETUP} beside {SETUP_SERVICE}"):
                    c.check_no_other_setup(self.entries({path: f"/{SETUP_UNIT_PATH}"}), SETUP_SERVICE)


if __name__ == "__main__":
    unittest.main()
