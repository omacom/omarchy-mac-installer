#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit tests for Engine/bootloader-provenance.json and Engine/verify-bootloader-provenance.py."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ENGINE_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = ENGINE_ROOT.parent
VERIFIER_PATH = ENGINE_ROOT / "verify-bootloader-provenance.py"

SPEC = importlib.util.spec_from_file_location("verify_bootloader_provenance", VERIFIER_PATH)
assert SPEC is not None and SPEC.loader is not None
VERIFIER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFIER)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class BootloaderProvenanceTests(unittest.TestCase):
    def _clone_minimal_repo(
        self, dst: Path, *, include_source_lock: bool = True
    ) -> tuple[dict, dict | None]:
        """Copy only non-Python bootloader files into a temp repo (optionally omitting source-lock.json)."""
        provenance = json.loads((ENGINE_ROOT / "bootloader-provenance.json").read_text(encoding="utf-8"))
        source_lock: dict | None = None

        rel_files = [
            "Engine/bootloader-provenance.json",
            "Engine/verify-restore-image.py",
            "Engine/overlay/m1n1/data/bootlogo_48.bin",
            "Engine/overlay/m1n1/data/bootlogo_128.bin",
            "Engine/overlay/m1n1/data/bootlogo_256.bin",
            "scripts/stage1-execute-window.json",
            "Recovery/Package.swift",
            "Recovery/build-app.sh",
            "Recovery/Resources/en.lproj/InfoPlist.strings",
            "Packaging/identity.conf",
            provenance["restore_image_decoder"]["binary"]["path"],
        ]
        for rec in provenance["restore_image_decoder"]["recipe_files"]:
            if rec["path"] not in rel_files:
                rel_files.append(rec["path"])
        if include_source_lock:
            rel_files.append("Engine/source-lock.json")
            source_lock = json.loads((ENGINE_ROOT / "source-lock.json").read_text(encoding="utf-8"))

        for rel in rel_files:
            src = REPO_ROOT / rel
            target = dst / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, target)

        shutil.copytree(REPO_ROOT / "Recovery/Sources/Account", dst / "Recovery/Sources/Account")
        shutil.copytree(REPO_ROOT / "Recovery/Native", dst / "Recovery/Native")
        return provenance, source_lock

    def test_production_repository_passes_full_verification_and_cli(self):
        verified = VERIFIER.verify(REPO_ROOT)
        self.assertEqual(verified["schema_version"], 1)

        proc = subprocess.run(
            [sys.executable, str(VERIFIER_PATH)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("Bootloader, Recovery, and restore-image provenance verified", proc.stdout)

    def test_standalone_verification_succeeds_without_ever_copying_source_lock_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            provenance, _ = self._clone_minimal_repo(root, include_source_lock=False)
            self.assertFalse((root / "Engine/source-lock.json").exists())
            with self.assertRaisesRegex(ValueError, "source-lock.json"):
                VERIFIER.verify(root, require_source_lock=True)
            VERIFIER.verify(root, require_source_lock=False)

            # Removing any required recipe file (e.g. go-vectors.json) must fail standalone too!
            dropped = copy.deepcopy(provenance)
            dropped["restore_image_decoder"]["recipe_files"] = [
                item
                for item in dropped["restore_image_decoder"]["recipe_files"]
                if not item["path"].endswith("go-vectors.json")
            ]
            (root / "Engine/bootloader-provenance.json").write_text(json.dumps(dropped))
            with self.assertRaisesRegex(ValueError, "recipe_files inventory incomplete"):
                VERIFIER.verify(root, require_source_lock=False)

            # Drifting aura_stage1 commit_prefix from AuraStage1.swift line 1 fails standalone!
            bad_ref = copy.deepcopy(provenance)
            bad_ref["aura_stage1"]["upstream_reference"]["commit_prefix"] = "deadbeef"
            (root / "Engine/bootloader-provenance.json").write_text(json.dumps(bad_ref))
            with self.assertRaisesRegex(ValueError, "AuraStage1.swift line 1 missing upstream reference"):
                VERIFIER.verify(root, require_source_lock=False)

    def test_unknown_key_duplicate_keys_and_bad_schema_version_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            provenance, _ = self._clone_minimal_repo(root)

            for bad_value in (2, True, 1.0, "1"):
                bad_schema = copy.deepcopy(provenance)
                bad_schema["schema_version"] = bad_value
                (root / "Engine/bootloader-provenance.json").write_text(json.dumps(bad_schema))
                with self.assertRaisesRegex(ValueError, "schema_version"):
                    VERIFIER.verify(root)

            extra_key = copy.deepcopy(provenance)
            extra_key["unexpected"] = True
            (root / "Engine/bootloader-provenance.json").write_text(json.dumps(extra_key))
            with self.assertRaisesRegex(ValueError, "keys mismatch"):
                VERIFIER.verify(root)

            # Duplicate JSON key must fail closed rather than silently last-key-wins.
            raw = json.dumps(provenance)
            dup_raw = raw.replace('"schema_version": 1', '"schema_version": 999, "schema_version": 1', 1)
            (root / "Engine/bootloader-provenance.json").write_text(dup_raw)
            with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
                VERIFIER.verify(root)

    def test_bootlogo_tamper_mismatched_binding_and_symlink_substitution_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            provenance, _ = self._clone_minimal_repo(root)
            logo = root / "Engine/overlay/m1n1/data/bootlogo_48.bin"
            original = logo.read_bytes()

            logo.write_bytes(original[:-1] + bytes([original[-1] ^ 0xFF]))
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                VERIFIER.verify(root)
            logo.write_bytes(original)

            # Swapping branding path <-> destination binding must fail closed.
            swapped = copy.deepcopy(provenance)
            swapped["m1n1"]["branding_overlay"][0]["destination"] = "m1n1/data/bootlogo_128.bin"
            swapped["m1n1"]["branding_overlay"][1]["destination"] = "m1n1/data/bootlogo_48.bin"
            (root / "Engine/bootloader-provenance.json").write_text(json.dumps(swapped))
            with self.assertRaisesRegex(ValueError, "unexpected path"):
                VERIFIER.verify(root)
            (root / "Engine/bootloader-provenance.json").write_text(json.dumps(provenance))

            logo.unlink()
            decoy = root / "decoy.bin"
            decoy.write_bytes(original)
            logo.symlink_to(decoy)
            with self.assertRaisesRegex(ValueError, "symlink"):
                VERIFIER.verify(root)

    def test_source_lock_cross_consistency_drift_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _, lock = self._clone_minimal_repo(root)
            assert lock is not None

            drifted = copy.deepcopy(lock)
            drifted["upstream_installer"]["submodules"][0]["commit"] = "0" * 40
            (root / "Engine/source-lock.json").write_text(json.dumps(drifted))
            with self.assertRaisesRegex(ValueError, "m1n1 upstream provenance disagrees"):
                VERIFIER.verify(root)

            drifted_artwork_url = copy.deepcopy(lock)
            drifted_artwork_url["upstream_installer"]["submodules"][1]["repository"] = "https://example.invalid/artwork.git"
            (root / "Engine/source-lock.json").write_text(json.dumps(drifted_artwork_url))
            with self.assertRaisesRegex(ValueError, "artwork submodule provenance disagrees"):
                VERIFIER.verify(root)

            drifted_restore = copy.deepcopy(lock)
            drifted_restore["restore_image_source"]["commit"] = "f" * 40
            (root / "Engine/source-lock.json").write_text(json.dumps(drifted_restore))
            with self.assertRaisesRegex(ValueError, "restore_image_decoder.source disagrees"):
                VERIFIER.verify(root)

            drifted_uefi = copy.deepcopy(lock)
            drifted_uefi["full_os_payload"]["uefi_source"]["sha256"] = "a" * 64
            (root / "Engine/source-lock.json").write_text(json.dumps(drifted_uefi))
            with self.assertRaisesRegex(ValueError, "uefi_source disagrees"):
                VERIFIER.verify(root)

            drifted_recipe = copy.deepcopy(lock)
            for item in drifted_recipe["build_recipe"]:
                if item["path"] == "RestoreImage/Package.swift":
                    item["sha256"] = "b" * 64
                    break
            (root / "Engine/source-lock.json").write_text(json.dumps(drifted_recipe))
            with self.assertRaisesRegex(ValueError, "recipe_files disagree"):
                VERIFIER.verify(root)

    def test_execute_window_drift_between_json_and_aura_stage1_swift_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            provenance, _ = self._clone_minimal_repo(root)
            aura_path = root / "Recovery/Sources/Account/AuraStage1.swift"
            tampered_swift = aura_path.read_text(encoding="utf-8").replace("0x8130...0x8FFF", "0x8132...0x8FFF")
            aura_bytes = tampered_swift.encode("utf-8")
            aura_path.write_bytes(aura_bytes)
            provenance["aura_stage1"]["swift_implementation"]["size_bytes"] = len(aura_bytes)
            provenance["aura_stage1"]["swift_implementation"]["sha256"] = _sha256(aura_bytes)
            (root / "Engine/bootloader-provenance.json").write_text(json.dumps(provenance))

            with self.assertRaisesRegex(ValueError, "executeWindowChipIDs"):
                VERIFIER.verify(root)

    def test_recovery_native_inventory_and_macos13_guards_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            provenance, _ = self._clone_minimal_repo(root)

            # Unpinned extra C file in Recovery/Native fails closed.
            extra_c = root / "Recovery/Native/rogue.c"
            extra_c.write_text("int rogue(void) { return 0; }\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "inventory mismatch"):
                VERIFIER.verify(root)
            extra_c.unlink()

            # Tampered Recovery/Native/Authorization.c fails closed.
            auth_c = root / "Recovery/Native/Authorization.c"
            orig_auth_c = auth_c.read_bytes()
            auth_c.write_bytes(orig_auth_c + b" ")
            with self.assertRaisesRegex(ValueError, "size mismatch"):
                VERIFIER.verify(root)
            auth_c.write_bytes(orig_auth_c)

            # Forbidden CryptoKit import inside Recovery/Sources/Account
            bad_account = root / "Recovery/Sources/Account/ExtraCheck.swift"
            bad_account.write_text("import CryptoKit\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "forbids importing CryptoKit"):
                VERIFIER.verify(root)
            bad_account.unlink()

            # Raising Recovery/Package.swift target above macOS 13 fails closed
            pkg = root / "Recovery/Package.swift"
            mutated = pkg.read_text(encoding="utf-8").replace(".macOS(.v13)", ".macOS(.v15)").encode("utf-8")
            pkg.write_bytes(mutated)
            provenance["recovery_native_layout"]["package_manifest"]["size_bytes"] = len(mutated)
            provenance["recovery_native_layout"]["package_manifest"]["sha256"] = _sha256(mutated)
            (root / "Engine/bootloader-provenance.json").write_text(json.dumps(provenance))
            with self.assertRaisesRegex(ValueError, r"\.macOS\(\.v13\)"):
                VERIFIER.verify(root)

    def test_restore_image_binary_build_record_verifier_script_and_symlink_tamper_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._clone_minimal_repo(root)

            binary = root / "Engine/RestoreImage/bin/omarchy-restore-image"
            raw = binary.read_bytes()
            binary.write_bytes(raw[:-1] + bytes([raw[-1] ^ 0x01]))
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                VERIFIER.verify(root)
            binary.write_bytes(raw)

            # Tampering Engine/verify-restore-image.py fails closed before importing it.
            verifier_py = root / "Engine/verify-restore-image.py"
            orig_verifier = verifier_py.read_bytes()
            verifier_py.write_bytes(orig_verifier + b"\n# tamper\n")
            with self.assertRaisesRegex(ValueError, "size mismatch"):
                VERIFIER.verify(root)
            verifier_py.write_bytes(orig_verifier)

            # Tampering Engine/RestoreImage/build-record.json fails closed.
            build_record = root / "Engine/RestoreImage/build-record.json"
            orig_rec = build_record.read_bytes()
            build_record.write_bytes(orig_rec + b" ")
            with self.assertRaisesRegex(ValueError, "size mismatch"):
                VERIFIER.verify(root)
            build_record.write_bytes(orig_rec)

            # Injecting a symlink anywhere under Engine/RestoreImage fails closed.
            sneaky_link = root / "Engine/RestoreImage/link.swift"
            sneaky_link.symlink_to(root / "Engine/RestoreImage/Package.swift")
            with self.assertRaisesRegex(ValueError, "symlink forbidden"):
                VERIFIER.verify(root)
            sneaky_link.unlink()

            # A real top-level SwiftPM .build/ directory containing its standard
            # debug -> arm64-apple-macosx/debug symlink is ignored after swift test,
            # while a symlinked top-level .build still fails closed.
            build_target = root / "Engine/RestoreImage/.build/arm64-apple-macosx/debug"
            build_target.mkdir(parents=True)
            (root / "Engine/RestoreImage/.build/debug").symlink_to("arm64-apple-macosx/debug")
            VERIFIER.verify(root)
            shutil.rmtree(root / "Engine/RestoreImage/.build")

            (root / "Engine/RestoreImage/.build").symlink_to(root / "Engine/RestoreImage/Sources")
            with self.assertRaisesRegex(ValueError, "symlink forbidden"):
                VERIFIER.verify(root)

    def test_path_traversal_non_canonical_and_decoy_path_substitution_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            provenance, _ = self._clone_minimal_repo(root)
            provenance["aura_stage1"]["swift_implementation"]["path"] = "../outside.swift"
            (root / "Engine/bootloader-provenance.json").write_text(json.dumps(provenance))
            with self.assertRaisesRegex(ValueError, "unsafe path traversal"):
                VERIFIER.verify(root)

            non_canon = json.loads((ENGINE_ROOT / "bootloader-provenance.json").read_text(encoding="utf-8"))
            non_canon["aura_stage1"]["swift_implementation"]["path"] = "Recovery//Sources/Account/AuraStage1.swift"
            (root / "Engine/bootloader-provenance.json").write_text(json.dumps(non_canon))
            with self.assertRaisesRegex(ValueError, "non-canonical"):
                VERIFIER.verify(root)

            decoy = root / "decoy-package.swift"
            decoy.write_bytes((root / "Recovery/Package.swift").read_bytes())
            provenance2 = json.loads((ENGINE_ROOT / "bootloader-provenance.json").read_text(encoding="utf-8"))
            provenance2["recovery_native_layout"]["package_manifest"]["path"] = "decoy-package.swift"
            (root / "Engine/bootloader-provenance.json").write_text(json.dumps(provenance2))
            with self.assertRaisesRegex(ValueError, "unexpected path"):
                VERIFIER.verify(root)


if __name__ == "__main__":
    unittest.main()
