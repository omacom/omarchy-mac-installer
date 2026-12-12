#!/usr/bin/env python3
"""Inspection of the Limine loader, its menu and command line, and the UKI: embedded initramfs and boot splash."""
import hashlib
import re
import tempfile
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import inspection_support  # noqa: E402
from inspection_support import inspection, fixtures  # noqa: E402


class LimineInspectionTest(inspection_support.InspectionCase):
    """Limine, the command line it boots and the UKI must be what the packages produce."""

    def test_limine_loader_is_not_its_packages(self):
        loader = fixtures.pe_image({".text": b"Another loader"})
        for rel in ("usr/share/limine/BOOTAA64.EFI", "boot/efi/EFI/BOOT/BOOTAA64.EFI"):
            (self.root / rel).write_bytes(loader)
        self.assertFails("boot-maintenance", "Limine loader")

    def test_limine_loader_menu_and_uki(self):
        esp = type("Esp", (), {"__truediv__": lambda _, rel: self.root / "boot/efi" / rel})()
        cases = {
            "loader": (lambda: (esp / "EFI/BOOT/BOOTAA64.EFI").write_bytes(fixtures.pe_image({".text": b"GRUB"})),
                       "ESP loader"),
            "menu": (lambda: (esp / "limine.conf").write_text("interface_branding: Omarchy Bootloader\n"),
                     "menu does not boot"),
            "hash": (lambda: (esp / "limine.conf").write_text(re.sub(r"#[0-9a-f]{128}", "#" + "0" * 128,
                                                                         (esp / "limine.conf").read_text())),
                     "hash differs"),
            "kernel": (lambda: (self.root / f"usr/lib/modules/{fixtures.RELEASE}/vmlinuz").write_bytes(b"MZ other"),
                       "release differs"),
            "identity": (lambda: (esp / "limine.conf").write_text(
                (esp / "limine.conf").read_text() + "comment: machine-id=" + "1" * 32 + "\n"), "machine identity"),
        }
        for name, (change, pattern) in cases.items():
            with self.subTest(name):
                self.setUp()
                change()
                self.assertFails("limine-uki", pattern)

    def limine_cmdline(self, defaults, uki, drop_ins=None, menu_cmdline=None, section=None):
        """Writes /etc/default/limine's command line lines DEFAULTS, the DROP_INS
        ({path: text}) and a UKI embedding UKI (or, given, the .cmdline SECTION
        as is), then validates the Limine artifacts."""
        limine = inspection.limine
        fixtures.write(self.root, "etc/default/limine", 'ESP_PATH="/boot/efi"\n' + defaults)
        for rel, text in (drop_ins or {}).items():
            fixtures.write(self.root, rel, text)
        path = self.root / "boot/efi/EFI/Linux/omarchy_linux-aurora.efi"
        sections = limine.pe_sections(path)
        sections[".cmdline"] = section if section is not None else uki.encode() + b" \n\0"
        data = fixtures.pe_image(sections)
        path.write_bytes(data)
        menu = self.root / "boot/efi/limine.conf"
        menu.write_text(menu.read_text().split("#")[0] + "#" + hashlib.blake2b(data).hexdigest() + "\n"
                        + (f"    cmdline: {menu_cmdline}\n" if menu_cmdline is not None else ""))
        return limine.validate_artifacts(self.root, "linux-aurora")

    def test_limine_command_line_composition_is_limine_entry_tools(self):
        """Each case's expected line is limine-entry-tool 1.40.0's --get-cmdline
        output for the same files (limine-mkinitcpio-hook 1.40.0-2)."""
        limine = inspection.limine
        usr, etc, conf = "usr/share/limine-entry-tool.d", "etc/limine-entry-tool.d", "etc/limine-entry-tool.conf"

        def line(operator, value):
            return f'KERNEL_CMDLINE[default]{operator}"{value}"\n'

        cases = {
            "= only": ({}, line("=", "base"), "base"),
            "+= only": ({}, line("+=", "base"), "base"),
            "= discards drop-ins": ({f"{etc}/10-a.conf": line("+=", "a")}, line("=", "base"), "base"),
            "one drop-in": ({f"{etc}/10-a.conf": line("+=", "dropin=1")}, line("+=", "base"), "base dropin=1"),
            "two drop-ins, in reverse": ({f"{etc}/10-a.conf": line("+=", "a"), f"{etc}/20-b.conf": line("+=", "b")},
                                         line("+=", "base"), "base b a"),
            "/usr, then /etc": ({f"{usr}/10-u.conf": line("+=", "u"), f"{etc}/10-e.conf": line("+=", "e")},
                                line("+=", "base"), "base e u"),
            "= in /etc resets /usr": ({f"{usr}/10-u.conf": line("+=", "u"), f"{etc}/10-e.conf": line("=", "e")},
                                      line("+=", "base"), "base e"),
            "= in a later drop-in resets": ({f"{etc}/10-a.conf": line("+=", "a"), f"{etc}/20-b.conf": line("=", "b")},
                                            line("+=", "base"), "base b"),
            "the conf file, after /usr": ({conf: line("+=", "conf"), f"{usr}/10-u.conf": line("+=", "u")},
                                          line("+=", "base"), "base conf u"),
            "the conf file, before /etc": ({conf: line("+=", "conf"), f"{etc}/10-x.conf": line("+=", "x")},
                                           line("+=", "base"), "base x conf"),
            "two default lines": ({}, line("+=", "base") + line("+=", "more"), "more base"),
            "spacing kept": ({f"{etc}/10-a.conf": 'KERNEL_CMDLINE[default] += "a b"\n'}, line("+=", "base  x"),
                             "base  x a b"),
            "an empty drop-in value": ({f"{etc}/10-a.conf": line("+=", "")}, line("+=", "base"), "base "),
        }
        for name, (files, defaults, expected) in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                for rel, text in files.items():
                    fixtures.write(root, rel, text)
                settings = limine.cmdline_sources(root, "linux-aurora") + limine.cmdline_settings(defaults, "defaults")
                self.assertEqual(limine.compose_cmdline(settings), expected)

    def test_limine_command_line_set_or_extended_by_drop_ins(self):
        base = self.inspect()["uki"]["cmdline"]
        etc, usr = "etc/limine-entry-tool.d", "usr/share/limine-entry-tool.d"
        two = {f"{etc}/10-a.conf": 'KERNEL_CMDLINE[default]+="a=1 x"\n',
               f"{etc}/20-b.conf": '# b\nKERNEL_CMDLINE[default] += "b=2"\n'}
        cases = {
            "set": (f'KERNEL_CMDLINE[default]="{base}"\n', base, {}),
            "set, drop-ins discarded": (f'KERNEL_CMDLINE[default]="{base}"\n', base, two),
            "extended, no drop-ins": (f'KERNEL_CMDLINE[default]+="{base}"\n', base, {}),
            "extended by one drop-in": (f'KERNEL_CMDLINE[default]+="{base}"\n', f"{base} dropin=1",
                                        {f"{etc}/10-a.conf": 'KERNEL_CMDLINE[default]+="dropin=1"\n'}),
            "extended by two, in reverse": (f'KERNEL_CMDLINE[default]+="{base}"\n', f"{base} b=2 a=1 x", two),
            "extended by /etc, /usr and the conf file": (
                f'KERNEL_CMDLINE[default] += "{base}"\n', f"{base} e c u",
                {f"{etc}/10-e.conf": 'KERNEL_CMDLINE[default]+="e"\n', f"{usr}/10-u.conf": 'KERNEL_CMDLINE[default]+="u"\n',
                 "etc/limine-entry-tool.conf": 'KERNEL_CMDLINE[default]+="c"\n'}),
            "a drop-in's = resetting": (f'KERNEL_CMDLINE[default]+="{base}"\n', f"{base} e",
                                        {f"{usr}/10-u.conf": 'KERNEL_CMDLINE[default]+="u"\n',
                                         f"{etc}/10-e.conf": 'KERNEL_CMDLINE[default]="e"\n'}),
        }
        for name, (defaults, uki, drop_ins) in cases.items():
            with self.subTest(name):
                self.setUp()
                sections = self.limine_cmdline(defaults, uki, drop_ins, menu_cmdline=uki)
                self.assertEqual(sections[".cmdline"], uki.encode() + b" \n\0")
                self.assertEqual(self.inspect()["checks"]["limine-uki"]["result"], "passed")

    def test_limine_command_line_refusals(self):
        limine = inspection.limine
        base = self.inspect()["uki"]["cmdline"]
        etc = "etc/limine-entry-tool.d"
        extend = f'KERNEL_CMDLINE[default]+="{base}"\n'
        two = {f"{etc}/10-a.conf": 'KERNEL_CMDLINE[default]+="a=1"\n',
               f"{etc}/20-b.conf": 'KERNEL_CMDLINE[default]+="b=2"\n'}
        evil = f"root=UUID={'0' * 8}-0000-0000-0000-{'0' * 12}"
        cases = {
            "two default lines": (extend + extend, f"{base} {base}", {}, "one generated"),
            "no default line": ("", "a=1", {f"{etc}/10-a.conf": 'KERNEL_CMDLINE[default]+="a=1"\n'}, "one generated"),
            "a kernel's own key": (extend + 'KERNEL_CMDLINE[linux-aurora]+="quiet"\n', base, {}, "replaces the linux-aurora"),
            "a drop-in's kernel key": (extend, base, {f"{etc}/10-k.conf": 'KERNEL_CMDLINE["linux-aurora"]+="k"\n'},
                                       "replaces the linux-aurora"),
            "the conf file's kernel key": (extend, base, {"etc/limine-entry-tool.conf": 'KERNEL_CMDLINE[linux-aurora]="k"\n'},
                                           "replaces the linux-aurora"),
            "an unreadable drop-in": (extend, f"{base} a", {f"{etc}/10-a.conf": 'KERNEL_CMDLINE[default]+="a" # c\n'},
                                      "unreadable"),
            "a quote inside a value": (extend, f'{base} a"b', {f"{etc}/10-a.conf": 'KERNEL_CMDLINE[default]+="a"b"\n'},
                                       "unreadable"),
            "a drop-in's single quotes": (extend, f"{base} a=' {evil} '",
                                          {f"{etc}/10-a.conf": f'KERNEL_CMDLINE[default]+="a=\' {evil} \'"\n'},
                                          "quotes or escapes"),
            "the defaults' single quotes": (f'KERNEL_CMDLINE[default]+="{base} a=\' {evil} \'"\n',
                                            f"{base} a=' {evil} '", {}, "quotes or escapes"),
            "a drop-in's backslash": (extend, f"{base} a=\\ b", {f"{etc}/10-a.conf": 'KERNEL_CMDLINE[default]+="a=\\ b"\n'},
                                      "quotes or escapes"),
            "a drop-in's encryption": (extend, f"{base} rd.luks.name=x=root",
                                       {f"{etc}/10-l.conf": 'KERNEL_CMDLINE[default]+="rd.luks.name=x=root"\n'}, "unsafe"),
            "a drop-in's second root": (extend, f"{base} {evil}",
                                        {f"{etc}/10-r.conf": f'KERNEL_CMDLINE[default]+="{evil}"\n'}, "unsafe"),
            "a drop-in's second rootfstype": (extend, f"{base} rootfstype=ext4 rootfstype=btrfs",
                                              {f"{etc}/10-t.conf": 'KERNEL_CMDLINE[default]+="rootfstype=ext4 rootfstype=btrfs"\n'},
                                              "unsafe"),
            "a drop-in's ro": (extend, f"{base} ro", {f"{etc}/10-r.conf": 'KERNEL_CMDLINE[default]+="ro"\n'}, "unsafe"),
            "a UKI missing a drop-in word": (extend, f"{base} b=2", two, "drop-ins"),
            "a UKI with an extra word": (extend, f"{base} b=2 a=1 c=3", two, "drop-ins"),
            "a UKI with the drop-ins in file order": (extend, f"{base} a=1 b=2", two, "drop-ins"),
            "a UKI with drop-in words before the defaults": (extend, f"b=2 a=1 {base}", two, "drop-ins"),
            "a UKI keeping words a drop-in's = reset": (
                extend, f"{base} b=2 a=1",
                {**two, f"{etc}/20-b.conf": 'KERNEL_CMDLINE[default]="b=2"\n'}, "drop-ins"),
            "a UKI ignoring the conf file": (extend, base, {"etc/limine-entry-tool.conf": 'KERNEL_CMDLINE[default]+="c"\n'},
                                             "drop-ins"),
            "a UKI with words no drop-in adds": (extend, f"{base} c=3", {}, "finalized defaults"),
            "a set line with drop-ins": (f'KERNEL_CMDLINE[default]="{base}"\n', f"{base} b=2 a=1", two, "finalized defaults"),
        }
        for name, (defaults, uki, drop_ins, pattern) in cases.items():
            with self.subTest(name):
                self.setUp()
                with self.assertRaisesRegex(limine.ContractError, pattern):
                    self.limine_cmdline(defaults, uki, drop_ins)
        with self.subTest("a drop-in that is a link"):
            self.setUp()
            (self.root / etc).mkdir(parents=True)
            (self.root / etc / "10-a.conf").symlink_to("/dev/null")
            with self.assertRaisesRegex(limine.ContractError, "not a regular file"):
                self.limine_cmdline(extend, base)
        with self.subTest("a menu override of the verified line"):
            self.setUp()
            with self.assertRaisesRegex(limine.ContractError, "overrides the verified"):
                self.limine_cmdline(extend, f"{base} b=2 a=1", two, menu_cmdline=base)

    def test_limine_menu_command_line_is_the_form_limine_entry_tool_writes(self):
        """Omarchy's drop-in leads its values with a space and repeats words:
        limine-entry-tool 1.40.0 composes the line with double spaces, and
        mkinitcpio 42.2 embeds it with each run of spaces squeezed to one and
        every word kept; --add-uki writes the menu's cmdline: without repeated
        words or extra spaces."""
        limine = inspection.limine
        base = self.inspect()["uki"]["cmdline"]
        drop_in = {"etc/limine-entry-tool.d/omarchy-defaults.conf":
                   'TARGET_OS_NAME="Omarchy"\n\n'
                   'KERNEL_CMDLINE[default]+=" quiet splash loglevel=0 systemd.show_status=false"\n\n'
                   '# Unpack synchronously.\nKERNEL_CMDLINE[default]+=" initramfs_async=0"\n'}
        defaults = f'KERNEL_CMDLINE[default]+="{base}"\n'
        raw = f"{base}  initramfs_async=0  quiet splash loglevel=0 systemd.show_status=false"
        squeezed = f"{base} initramfs_async=0 quiet splash loglevel=0 systemd.show_status=false"
        cleaned = f"{base} initramfs_async=0 systemd.show_status=false"
        self.assertEqual(limine.uki_cmdline_section(raw), squeezed.encode() + b" \n\0")
        for name, menu in (("the menu's form", cleaned), ("no menu override", None)):
            with self.subTest(name):
                self.setUp()
                sections = self.limine_cmdline(defaults, squeezed, drop_in, menu_cmdline=menu)
                self.assertEqual(sections[".cmdline"], squeezed.encode() + b" \n\0")
                self.assertEqual(self.inspect()["checks"]["limine-uki"]["result"], "passed")
        with self.subTest("the composed line's spaces, which mkinitcpio does not embed"):
            self.setUp()
            with self.assertRaisesRegex(limine.ContractError, "differs from finalized defaults and drop-ins"):
                self.limine_cmdline(defaults, raw, drop_in, menu_cmdline=cleaned)
        for name, menu in (("the UKI's raw line", raw), ("the UKI's line", squeezed),
                           ("a word missing", cleaned.replace(" initramfs_async=0", "")),
                           ("an extra word", cleaned + " nomodeset"), ("another order", f"initramfs_async=0 {base}")):
            with self.subTest(name):
                self.setUp()
                with self.assertRaisesRegex(limine.ContractError, "overrides the verified"):
                    self.limine_cmdline(defaults, squeezed, drop_in, menu_cmdline=menu)
        with self.subTest("a repeated root, which the menu's form would hide"):
            self.setUp()
            root = next(word for word in base.split() if word.startswith("root="))
            repeated = {"etc/limine-entry-tool.d/10-root.conf": f'KERNEL_CMDLINE[default]+=" {root}"\n'}
            with self.assertRaisesRegex(limine.ContractError, "unsafe"):
                self.limine_cmdline(defaults, f"{base} {root}", repeated, menu_cmdline=base)
        self.assertEqual(limine.menu_cmdline(raw), cleaned)

    def test_built_command_line_is_limine_entry_tools(self):
        limine = inspection.limine
        uki = self.root / "boot/efi/EFI/Linux/omarchy_linux-aurora.efi"
        line = limine.pe_sections(uki)[".cmdline"][:-3].decode()
        limine.check_built_cmdline(uki, line)
        limine.check_built_cmdline(uki, line.replace(" ", "  ") + "  ")
        for expected in ("", line + " a=1", line.replace(" splash", ""), line + "\nother", "#" + line,
                         line + "\r", line + "\0", line.replace(" ", "\t", 1), line.replace(" splash", "") + " splash"):
            with self.subTest(expected=expected), self.assertRaises(limine.ContractError):
                limine.check_built_cmdline(uki, expected)

    def test_mkinitcpio_cmdline_section_is_mkinitcpio_42_2s(self):
        """mkinitcpio 42.2's build_uki (usr/bin/mkinitcpio:610):
        printf '%s\\n\\0' "$(grep -ha -- '^[^#]' FILE | tr -s '\\n' ' ')"."""
        section = inspection.limine.mkinitcpio_cmdline_section
        cases = {
            "one line": ("a b\n", b"a b \n\0"),
            "no final newline": ("a b", b"a b \n\0"),
            "runs of spaces": ("a  b   c\n", b"a b c \n\0"),
            "trailing spaces": ("a b   \n", b"a b \n\0"),
            "a leading space": ("  a b\n", b" a b \n\0"),
            "tabs are not squeezed": ("a\t\tb \tc\n", b"a\t\tb \tc \n\0"),
            "repeated words": ("quiet a quiet a\n", b"quiet a quiet a \n\0"),
            "lines": ("a\nb  \n c\n", b"a b c \n\0"),
            "comments and empty lines": ("# x\n\na\n#b\n\n c#d\n", b"a c#d \n\0"),
            "nothing": ("# x\n\n", b"\n\0"),
            "a carriage return": ("a \r\n", b"a \r \n\0"),
        }
        for name, (text, expected) in cases.items():
            with self.subTest(name):
                self.assertEqual(section(text), expected)
        with self.assertRaisesRegex(inspection.limine.ContractError, "NUL"):
            section("a\0b\n")

    CAPTURED_DEFAULTS = (
        'TARGET_OS_NAME="Omarchy"\nENABLE_UKI=yes\nCUSTOM_UKI_NAME="omarchy"\nFIND_BOOTLOADERS=no\n'
        'KERNEL_CMDLINE[default]+="root=UUID=4f4d5801-524f-4f54-8000-000000000001 rw '
        'rootflags=subvol=@,x-systemd.device-timeout=0 zswap.enabled=0 rootfstype=btrfs quiet splash loglevel=0 '
        'systemd.show_status=false rd.udev.log_level=0 vt.global_cursor_default=0 plymouth.ignore-serial-consoles"\n')
    CAPTURED_DROP_IN = (
        'TARGET_OS_NAME="Omarchy"\n\n'
        'KERNEL_CMDLINE[default]+=" quiet splash loglevel=0 systemd.show_status=false rd.udev.log_level=0 '
        'vt.global_cursor_default=0"\n\n'
        '# Unpack synchronously until the race is fixed upstream.\n'
        'KERNEL_CMDLINE[default]+=" initramfs_async=0"\n\n'
        '# A dumb $TERM for the console makes systemd skip the query.\n'
        'KERNEL_CMDLINE[default]+=" systemd.tty.term.console=dumb"\n\nCUSTOM_UKI_NAME="omarchy"\nENABLE_UKI=yes\n')
    CAPTURED_SECTION = (
        b"root=UUID=4f4d5801-524f-4f54-8000-000000000001 rw rootflags=subvol=@,x-systemd.device-timeout=0 "
        b"zswap.enabled=0 rootfstype=btrfs quiet splash loglevel=0 systemd.show_status=false "
        b"rd.udev.log_level=0 vt.global_cursor_default=0 plymouth.ignore-serial-consoles "
        b"systemd.tty.term.console=dumb initramfs_async=0 quiet splash loglevel=0 "
        b"systemd.show_status=false rd.udev.log_level=0 vt.global_cursor_default=0 \n\0")

    def captured_uki(self, section):
        uki = self.root / "boot/efi/EFI/Linux/omarchy_linux-aurora.efi"
        sections = inspection.limine.pe_sections(uki)
        sections[".cmdline"] = section
        uki.write_bytes(fixtures.pe_image(sections))
        return uki

    def test_a_real_mkinitcpio_42_2_uki_command_line(self):
        limine = inspection.limine
        self.assertEqual(hashlib.sha256(self.CAPTURED_SECTION).hexdigest(),
                         "5f5df601ab2d3668f4bed2a27d6b4918b568b9bc5ef7d896e7c3b154f13174d9")
        drop_in = {"etc/limine-entry-tool.d/omarchy-defaults.conf": self.CAPTURED_DROP_IN}
        fixtures.write(self.root, "etc/default/limine", self.CAPTURED_DEFAULTS)
        fixtures.write(self.root, "etc/limine-entry-tool.d/omarchy-defaults.conf", self.CAPTURED_DROP_IN)
        composed = limine.composed_cmdline(self.root, "linux-aurora")
        self.assertEqual(composed, (
            "root=UUID=4f4d5801-524f-4f54-8000-000000000001 rw rootflags=subvol=@,x-systemd.device-timeout=0 "
            "zswap.enabled=0 rootfstype=btrfs quiet splash loglevel=0 systemd.show_status=false rd.udev.log_level=0 "
            "vt.global_cursor_default=0 plymouth.ignore-serial-consoles  systemd.tty.term.console=dumb  "
            "initramfs_async=0  quiet splash loglevel=0 systemd.show_status=false rd.udev.log_level=0 "
            "vt.global_cursor_default=0"))
        self.assertNotEqual(self.CAPTURED_SECTION, composed.encode() + limine.UKI_CMDLINE_END)
        self.assertEqual(limine.uki_cmdline_section(composed), self.CAPTURED_SECTION)
        line = self.CAPTURED_SECTION[:-3].decode()
        uuid, other = "4f4d5801-524f-4f54-8000-000000000001", "4f4d5801-524f-4f54-8000-000000000002"
        changed = {
            "the composed line as is": composed.encode() + limine.UKI_CMDLINE_END,
            "a wrong word": line.replace("splash", "nosplash", 1).encode() + limine.UKI_CMDLINE_END,
            "a dropped word": line.replace(" zswap.enabled=0", "").encode() + limine.UKI_CMDLINE_END,
            "two words swapped": line.replace("rw rootflags", "rootflags", 1).replace(
                "rootfstype=btrfs", "rootfstype=btrfs rw").encode() + limine.UKI_CMDLINE_END,
            "another root": line.replace(uuid, other).encode() + limine.UKI_CMDLINE_END,
            "another subvolume": line.replace("subvol=@,", "subvol=@home,").encode() + limine.UKI_CMDLINE_END,
            "an encrypted root": (line + " rd.luks.name=x=root").encode() + limine.UKI_CMDLINE_END,
            "a repeated word removed": line.rsplit(" quiet splash", 1)[0].encode()
            + b" loglevel=0 systemd.show_status=false rd.udev.log_level=0 vt.global_cursor_default=0"
            + limine.UKI_CMDLINE_END,
            "the words deduplicated": limine.menu_cmdline(line).encode() + limine.UKI_CMDLINE_END,
            "no trailing space": line.encode() + b"\n\0",
            "no NUL": line.encode() + b" \n",
            "no newline": line.encode() + b" \0",
            "two trailing spaces": line.encode() + b"  \n\0",
            "trailing bytes": self.CAPTURED_SECTION + b"x",
            "a second NUL": self.CAPTURED_SECTION + b"\0",
            "a tab for a space": line.replace(" ", "\t", 1).encode() + limine.UKI_CMDLINE_END,
            "a double space": line.replace(" ", "  ", 1).encode() + limine.UKI_CMDLINE_END,
            "a leading space": b" " + self.CAPTURED_SECTION,
        }
        with self.subTest("the real UKI, at build time"):
            limine.check_built_cmdline(self.captured_uki(self.CAPTURED_SECTION), composed)
        with self.subTest("the real UKI, at inspection"):
            sections = self.limine_cmdline(self.CAPTURED_DEFAULTS, "", drop_in, section=self.CAPTURED_SECTION,
                                           menu_cmdline=limine.menu_cmdline(composed))
            self.assertEqual(limine.kernel_cmdline(self.root, "linux-aurora", sections), line)
            report = self.inspect()
            self.assertEqual(report["checks"]["limine-uki"]["result"], "passed", report["checks"]["limine-uki"])
            self.assertEqual(report["uki"]["cmdline"], line)
        for name, section in changed.items():
            with self.subTest(name, at="build"), self.assertRaisesRegex(limine.ContractError, "not limine-entry-tool's"):
                limine.check_built_cmdline(self.captured_uki(section), composed)
            with self.subTest(name, at="inspection"):
                self.setUp()
                with self.assertRaisesRegex(limine.ContractError, "UKI command line differs from finalized defaults"):
                    self.limine_cmdline(self.CAPTURED_DEFAULTS, "", drop_in, section=section)

    def test_embedded_initramfs_without_the_boot_packages_hooks(self):
        limine = inspection.limine
        members = {name: b"x" for name in limine.INITRD_FILES if "omarchy-mac-encrypt" not in name}
        members.update(limine.INITRD_LINKS)
        uki = self.root / "boot/efi/EFI/Linux/omarchy_linux-aurora.efi"
        sections = limine.pe_sections(uki)
        sections[".initrd"] = fixtures.initramfs(members)
        data = fixtures.pe_image(sections)
        uki.write_bytes(data)
        menu = self.root / "boot/efi/limine.conf"
        menu.write_text(menu.read_text().split("#")[0] + "#" + hashlib.blake2b(data).hexdigest() + "\n")
        self.assertFails("embedded-initramfs", "omarchy-mac-encrypt")

    def test_embedded_initramfs_accepts_published_boot_package_without_extra_root_gate(self):
        limine = inspection.limine
        extra_gate = "usr/lib/systemd/system/sysroot.mount.d/10-omarchy-mac-encrypt-required.conf"
        members = limine.initramfs_files(fixtures.good_initramfs(),
                                        set(limine.INITRD_FILES) | {extra_gate})
        members.update(limine.INITRD_LINKS)
        members.pop(extra_gate, None)
        self.replace_uki(initrd=fixtures.initramfs(members))
        report = self.inspect()
        self.assertEqual(report["checks"]["embedded-initramfs"]["result"], "passed",
                         report["checks"]["embedded-initramfs"])

    def replace_uki(self, initrd=None, cmdline=None):
        """Rebuilds the UKI with another initramfs or command line, keeping the menu's hash and
        /etc/default/limine in step so only the splash is wrong."""
        limine = inspection.limine
        uki = self.root / "boot/efi/EFI/Linux/omarchy_linux-aurora.efi"
        sections = limine.pe_sections(uki)
        if initrd is not None:
            sections[".initrd"] = initrd
        if cmdline is not None:
            sections[".cmdline"] = cmdline.encode() + b" \n\0"
            fixtures.write(self.root, "etc/default/limine", f'KERNEL_CMDLINE[default]="{cmdline}"\n')
        data = fixtures.pe_image(sections)
        uki.write_bytes(data)
        menu = self.root / "boot/efi/limine.conf"
        menu.write_text(menu.read_text().split("#")[0] + "#" + hashlib.blake2b(data).hexdigest() + "\n")

    def test_embedded_btrfs_must_run_on_target_without_build_host(self):
        limine = inspection.limine
        base = limine.initramfs_files(fixtures.good_initramfs(), set(limine.INITRD_FILES))
        base.update(limine.INITRD_LINKS)
        wrong_arch = bytearray(base["usr/bin/btrfs"])
        wrong_arch[18:20] = (62).to_bytes(2, "little")
        cases = (
            b'#!/bin/sh\nexec /run/omarchy-native-fs/bin/btrfs "$@"\n',
            bytes(wrong_arch),
            b"\x7fELF\x02\x01\x01",
        )
        for contents in cases:
            with self.subTest(contents=contents):
                self.replace_uki(initrd=fixtures.initramfs({**base, "usr/bin/btrfs": contents}))
                self.assertFails("embedded-initramfs", "btrfs is not an AArch64 ELF")

    def test_boot_splash(self):
        bgrt = b"# Administrator customizations go in this file\n[Daemon]\nTheme=bgrt\n"
        cmdline = self.inspect()["uki"]["cmdline"]
        cases = (
            ("the image's own theme", lambda: fixtures.write(self.root, "etc/plymouth/plymouthd.conf", bgrt),
             "image's Plymouth theme is bgrt"),
            ("no theme chosen, so the packaged bgrt",
             lambda: fixtures.write(self.root, "etc/plymouth/plymouthd.conf",
                                    b"# Administrator customizations go in this file\n#[Daemon]\n#Theme=fade-in\n"),
             "image's Plymouth theme is bgrt"),
            ("the initramfs's theme", lambda: self.replace_uki(
                initrd=fixtures.good_initramfs(fixtures.plymouth_members(config=bgrt))), "initramfs shows the bgrt"),
            ("an initramfs without the configuration", lambda: self.replace_uki(
                initrd=fixtures.good_initramfs(fixtures.plymouth_members(config=None))), "initramfs shows the bgrt"),
            ("an initramfs without Plymouth", lambda: self.replace_uki(initrd=fixtures.good_initramfs({})),
             "initramfs shows the unset"),
            ("an initramfs without the theme", lambda: self.replace_uki(
                initrd=fixtures.good_initramfs(fixtures.plymouth_members(theme=False))), "initramfs lacks"),
            ("a boot line that lets Plymouth fall back to text",
             lambda: self.replace_uki(cmdline=cmdline.replace(" plymouth.ignore-serial-consoles", "")),
             "lacks plymouth.ignore-serial-consoles"),
            ("a boot line without the splash", lambda: self.replace_uki(cmdline=cmdline.replace(" splash", "")),
             "lacks splash"),
        )
        for name, change, pattern in cases:
            with self.subTest(name):
                self.setUp()
                change()
                report = self.assertFails("boot-splash", pattern)
                self.assertEqual(report["failed_checks"], ["boot-splash"])


if __name__ == "__main__":
    unittest.main()
