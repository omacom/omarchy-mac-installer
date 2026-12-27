#!/usr/bin/env python3
"""Tests for scripts/recovery_input_key.py."""
from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "recovery_input_key.py"

spec = importlib.util.spec_from_file_location("recovery_input_key", SCRIPT)
rik = importlib.util.module_from_spec(spec)
sys.modules["recovery_input_key"] = rik
spec.loader.exec_module(rik)


class RecoveryInputKeyTests(unittest.TestCase):
    def test_real_checkout_produces_deterministic_key_and_tag(self):
        key1, entries1 = rik.compute_key(ROOT)
        key2, entries2 = rik.compute_key(ROOT)
        self.assertEqual(key1, key2)
        self.assertEqual(entries1, entries2)
        self.assertRegex(key1, r"^[0-9a-f]{64}$")
        self.assertEqual(rik.release_tag(key1), f"recovery-{key1[:16]}")
        self.assertEqual(set(entries1), {"developer_dir", *rik.INPUT_PATHS})

    def test_every_input_path_and_developer_dir_changes_the_key(self):
        tmp = Path(tempfile.mkdtemp(prefix="omarchy-recovery-key-"))
        self.addCleanup(shutil.rmtree, tmp)

        def git(*args: str) -> str:
            return subprocess.check_output(["git", "-C", str(tmp), *args], text=True).strip()

        git("init", "-q", "-b", "main")
        (tmp / "Recovery").mkdir()
        (tmp / "Recovery" / "main.swift").write_text("let a = 1\n")
        (tmp / "Packaging").mkdir()
        (tmp / "Packaging" / "identity.conf").write_text('INSTALLER_RECOVERY_APP_NAME="Probe Recovery"\n')
        (tmp / "Development" / "RecoveryAccountQualification").mkdir(parents=True)
        (tmp / "Development" / "RecoveryAccountQualification" / "main.swift").write_text("let b = 1\n")
        (tmp / "Package.swift").write_text("// package\n")
        (tmp / ".github" / "workflows").mkdir(parents=True)
        (tmp / ".github" / "workflows" / "recovery-app.yml").write_text(
            "    env:\n      DEVELOPER_DIR: /Applications/Xcode_26.2.app/Contents/Developer\n"
        )
        (tmp / "scripts").mkdir()
        (tmp / "scripts" / "stage1-execute-window.json").write_text('{"chips": []}\n')
        (tmp / "README.md").write_text("unrelated\n")
        git("add", ".")
        git("-c", "user.name=t", "-c", "user.email=t@invalid", "commit", "-q", "-m", "init")
        first_commit = git("rev-parse", "HEAD")

        base_key, _ = rik.compute_key(tmp)

        # Unrelated file must NOT change the key.
        (tmp / "README.md").write_text("unrelated change\n")
        git("-c", "user.name=t", "-c", "user.email=t@invalid", "commit", "-q", "-am", "readme")
        self.assertEqual(rik.compute_key(tmp)[0], base_key)

        # Changing DEVELOPER_DIR must change the key.
        dev_key, _ = rik.compute_key(tmp, developer_dir="/Applications/Xcode_26.3.app/Contents/Developer")
        self.assertNotEqual(dev_key, base_key)

        # Changing each tracked input path (including execute window and build workflow recipe) must produce a distinct key.
        seen = {base_key, dev_key}
        for rel, addition in (
            ("Recovery/main.swift", "// mutated\n"),
            ("Packaging/identity.conf", "# mutated\n"),
            ("Development/RecoveryAccountQualification/main.swift", "// mutated\n"),
            ("Package.swift", "// mutated\n"),
            ("scripts/stage1-execute-window.json", "\n"),
            (".github/workflows/recovery-app.yml", "# recipe change\n"),
        ):
            target = tmp / rel
            target.write_text(target.read_text() + addition)
            git("-c", "user.name=t", "-c", "user.email=t@invalid", "commit", "-q", "-am", f"change {rel}")
            new_key, _ = rik.compute_key(tmp)
            self.assertNotIn(new_key, seen, rel)
            seen.add(new_key)

        # Historical --ref must read DEVELOPER_DIR from that ref, not from working tree.
        (tmp / ".github" / "workflows" / "recovery-app.yml").write_text(
            "    env:\n      DEVELOPER_DIR: '/Applications/Xcode_99.0.app/Contents/Developer'  # pinned\n"
        )
        git("-c", "user.name=t", "-c", "user.email=t@invalid", "commit", "-q", "-am", "quoted developer dir with comment")
        self.assertEqual(rik.default_developer_dir(tmp, "HEAD"), "/Applications/Xcode_99.0.app/Contents/Developer")
        self.assertEqual(rik.compute_key(tmp, ref=first_commit)[0], base_key)
        self.assertEqual(
            rik._parse_yaml_scalar('"/Applications/Xcode_26.2.app/Contents/Developer" # inline'),
            "/Applications/Xcode_26.2.app/Contents/Developer",
        )
        self.assertEqual(
            rik._parse_yaml_scalar("/Applications/Xcode_26.2.app/Contents/Developer # inline"),
            "/Applications/Xcode_26.2.app/Contents/Developer",
        )

    def test_cli_outputs_github_output_lines(self):
        proc = subprocess.run(
            [sys.executable, "-I", str(SCRIPT), "--github-output"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        lines = dict(line.split("=", 1) for line in proc.stdout.strip().splitlines())
        self.assertRegex(lines["key"], r"^[0-9a-f]{64}$")
        self.assertEqual(lines["tag"], f"recovery-{lines['key'][:16]}")


if __name__ == "__main__":
    unittest.main()
