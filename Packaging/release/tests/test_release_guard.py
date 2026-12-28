"""The app release guard refuses an app that carries anything of the lab lane."""
from __future__ import annotations

import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

GUARD = Path(__file__).resolve().parents[1] / "release-guard"


def load_guard():
    loader = importlib.machinery.SourceFileLoader("release_guard", str(GUARD))
    spec = importlib.util.spec_from_loader("release_guard", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


guard = load_guard()
VALUES = guard.identity()
TEAM = VALUES["INSTALLER_TEAM_ID"]
APP_ID = VALUES["INSTALLER_APP_IDENTIFIER"]
HELPER_ID = VALUES["INSTALLER_HELPER_IDENTIFIER"]
DECODER_ID = VALUES["INSTALLER_RESTORE_IMAGE_IDENTIFIER"]


def team_requirement(identifier: str) -> str:
    return f'anchor apple generic and identifier "{identifier}" and certificate leaf[subject.OU] = "{TEAM}"'


def macho(sections: dict[tuple[str, str], bytes] | None = None, libraries: tuple[tuple[int, str], ...] = ()) -> bytes:
    """A thin arm64 Mach-O with one LC_SEGMENT_64 followed by the supplied library commands."""
    import struct
    sections = sections or {}
    commands = []
    segment_size = 72 + 80 * len(sections)
    dylib_sizes = [(24 + len(name) + 1 + 7) // 8 * 8 for _, name in libraries]
    data_at = 32 + segment_size + sum(dylib_sizes)
    entries, payload = b"", b""
    for (segment, section), body in sections.items():
        entries += struct.pack("<16s16sQQIIIIIIII", section.encode(), segment.encode(), 0, len(body),
                               data_at + len(payload), 0, 0, 0, 0, 0, 0, 0)
        payload += body
    commands.append(struct.pack("<II16sQQQQiiII", 0x19, segment_size, b"__TEXT", 0, 0, 0, 0, 0, 0,
                                len(sections), 0) + entries)
    for (cmd, name), size in zip(libraries, dylib_sizes):
        commands.append(struct.pack("<IIIIII", cmd, size, 24, 0, 0, 0) + name.encode().ljust(size - 24, b"\0"))
    body = b"".join(commands)
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, len(commands), len(body), 0, 0)
    return header + body + payload


def blessed_helper(environment: dict[str, str] | None) -> bytes:
    job = {"Label": "helper", "MachServices": {"helper": True}, "UserName": "root"}
    if environment is not None:
        job["EnvironmentVariables"] = environment
    return macho({("__TEXT", "__launchd_plist"): plistlib.dumps(job, fmt=plistlib.FMT_XML)})


class ReleaseGuardTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.app = Path(self.temp.name) / f"{VALUES['INSTALLER_APP_NAME']}.app"
        self.make_app()

    def tearDown(self) -> None:
        self.temp.cleanup()

    # ── a public app, as build-app.sh assembles it for the Developer ID ──────
    def make_app(self, trust_root: bytes | None = None) -> None:
        contents = self.app / "Contents"
        for directory in ("MacOS", "Helpers", "Resources/Release", "Resources/Engine/artifacts",
                          "Library/LaunchDaemons", "Library/LaunchServices"):
            (contents / directory).mkdir(parents=True, exist_ok=True)
        self.write_plist(contents / "Info.plist", {
            "CFBundleIdentifier": APP_ID,
            "CFBundleShortVersionString": "2.2.0",
            "SMPrivilegedExecutables": {HELPER_ID: team_requirement(HELPER_ID)},
        })
        self.write_plist(contents / f"Library/LaunchDaemons/{HELPER_ID}.plist", {
            "Label": HELPER_ID,
            "EnvironmentVariables": {"OMARCHY_CLIENT_CODE_SIGNING_REQUIREMENT": team_requirement(APP_ID)},
        })
        (contents / "MacOS/OmarchyAppleInstallerApp").write_bytes(b"\xcf\xfa\xed\xfe" + b"\0" * 64 + b"app code")
        (contents / f"Library/LaunchServices/{HELPER_ID}").write_bytes(
            blessed_helper({"OMARCHY_CLIENT_CODE_SIGNING_REQUIREMENT": team_requirement(APP_ID)}))
        (contents / "Helpers/omarchy-restore-image").write_bytes(b"\xcf\xfa\xed\xfe" + b"\0" * 64 + b"decoder")
        self.set_trust_root(trust_root or bytes(range(1, 33)))
        self.write_engine({"installer/main.py": b"print('engine')\n"})

    def set_trust_root(self, key: bytes, **overrides) -> None:
        release = self.app / "Contents/Resources/Release"
        (release / "trust-root.ed25519.pub").write_bytes(key)
        base = VALUES["INSTALLER_CATALOG_BASE"]
        descriptor = {
            "schema_version": 3,
            "default_channel": "edge",
            "channels": {c: {"catalog_url": f"{base}/catalog-{c}.signed.json"} for c in ("stable", "rc", "edge")},
            "trust_root_fingerprint": f"sha256:{hashlib.sha256(key).hexdigest()}",
            "helper_mach_service_name": HELPER_ID,
            "helper_code_signing_requirement": team_requirement(HELPER_ID),
        }
        descriptor.update(overrides)
        (release / "release.json").write_text(json.dumps(descriptor, indent=2))

    def write_engine(self, members: dict[str, bytes]) -> None:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            for name, data in members.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
        (self.app / "Contents/Resources/Engine/artifacts/installer-test.tar.gz").write_bytes(buffer.getvalue())

    @staticmethod
    def write_plist(path: Path, value: dict) -> None:
        with path.open("wb") as output:
            plistlib.dump(value, output)

    def edit_plist(self, relative: str, change) -> None:
        path = self.app / relative
        value = plistlib.loads(path.read_bytes())
        change(value)
        self.write_plist(path, value)

    def findings(self) -> list[str]:
        scan = guard.Guard()
        scan.scan_path(self.app)
        return scan.findings

    def assertRefused(self, fragment: str) -> None:
        findings = self.findings()
        self.assertTrue(any(fragment in finding for finding in findings),
                        f"no finding mentions {fragment!r}: {findings}")

    # ── the cases ───────────────────────────────────────────────────────────
    def recovery_template(self):
        app = self.app / "Contents/Resources/RecoveryTemplate" / (VALUES["INSTALLER_RECOVERY_APP_NAME"] + ".app")
        (app / "Contents/MacOS").mkdir(parents=True)
        (app / "Contents/Resources").mkdir()
        self.write_plist(app / "Contents/Info.plist", {
            "CFBundleIdentifier": "org.aurorasilicon.omarchy.recovery.recovery",
            "CFBundleExecutable": "OmarchyRecovery",
            "CFBundleDisplayName": VALUES["INSTALLER_RECOVERY_APP_NAME"],
            "OmarchyRecoveryBuildMode": "recovery",
            "OmarchyRecoveryDataLayout": "external-install-data-v1",
        })
        (app / "Contents/MacOS/OmarchyRecovery").write_bytes(macho())
        return app

    def test_public_app_can_bundle_its_native_recovery_template(self):
        self.recovery_template()
        self.assertEqual(self.findings(), [])

    def test_a_blessed_helper_must_carry_the_client_requirement_in_its_embedded_job(self):
        # SMJobBless runs the job embedded in the helper binary, not the package's
        # daemon plist; the helper derives its decoder and Recovery-template
        # requirements from the embedded client requirement (Swift logic tested in
        # RecoveryTemplateIdentityTests).
        helper = self.app / f"Contents/Library/LaunchServices/{HELPER_ID}"
        for environment in (None, {}, {"OMARCHY_CLIENT_CODE_SIGNING_REQUIREMENT": f'identifier "{APP_ID}"'}):
            helper.write_bytes(blessed_helper(environment))
            self.assertRefused("embedded job does not pin the Developer ID client")

    def test_a_helper_without_an_embedded_job_is_refused(self):
        (self.app / f"Contents/Library/LaunchServices/{HELPER_ID}").write_bytes(macho())
        self.assertRefused("no embedded __launchd_plist")
        (self.app / f"Contents/Library/LaunchServices/{HELPER_ID}").write_bytes(
            macho({("__TEXT", "__launchd_plist"): b"<plist><dict>"}))
        self.assertRefused("embedded __launchd_plist is unreadable")
        (self.app / f"Contents/Library/LaunchServices/{HELPER_ID}").unlink()
        self.assertRefused("the helper, is missing")

    def test_a_pinned_template_requirement_must_be_a_code_hash(self):
        helper = self.app / f"Contents/Library/LaunchServices/{HELPER_ID}"
        client = {"OMARCHY_CLIENT_CODE_SIGNING_REQUIREMENT": team_requirement(APP_ID)}
        helper.write_bytes(blessed_helper({**client, "OMARCHY_RECOVERY_TEMPLATE_REQUIREMENT": 'cdhash H"' + "a" * 40 + '"'}))
        self.assertEqual(self.findings(), [])
        helper.write_bytes(blessed_helper({**client, "OMARCHY_RECOVERY_TEMPLATE_REQUIREMENT": "anchor apple"}))
        self.assertRefused("Recovery-template requirement 'anchor apple' is malformed")

    def test_the_signed_template_must_also_satisfy_an_embedded_pin(self):
        template = self.recovery_template()
        helper = self.app / f"Contents/Library/LaunchServices/{HELPER_ID}"
        pin = 'cdhash H"' + "a" * 40 + '"'
        helper.write_bytes(blessed_helper({
            "OMARCHY_CLIENT_CODE_SIGNING_REQUIREMENT": team_requirement(APP_ID),
            "OMARCHY_RECOVERY_TEMPLATE_REQUIREMENT": pin,
        }))

        def codesign(args, **kwargs):
            if "-R=" + pin in args:
                self.assertEqual(args[-1], str(template))
                return subprocess.CompletedProcess(args, mismatch)
            return subprocess.CompletedProcess(args, 0, stdout=b"")

        with patch.object(guard.Guard, "developer_id_signed", return_value=True), patch.object(subprocess, "run", codesign):
            mismatch = 0
            self.assertEqual(self.findings(), [])
            mismatch = 1
            self.assertRefused("embedded Recovery-template pin")

    def test_a_fat_helper_is_read_slice_by_slice(self):
        import struct
        thin = blessed_helper({"OMARCHY_CLIENT_CODE_SIGNING_REQUIREMENT": team_requirement(APP_ID)})
        helper = self.app / f"Contents/Library/LaunchServices/{HELPER_ID}"
        first = struct.pack(">IIIII", 0x01000007, 3, 4096, len(thin), 12)
        for second in (thin, blessed_helper(None)):
            fat = struct.pack(">II", 0xCAFEBABE, 2) + first + struct.pack(">IIIII", 0x0100000C, 0, 8192, len(second), 12)
            helper.write_bytes(fat.ljust(4096, b"\0") + thin.ljust(4096, b"\0") + second)
            if second == thin:
                self.assertEqual(self.findings(), [])
            else:
                self.assertRefused("embedded job does not pin the Developer ID client")

    def test_a_fat_entry_must_point_to_a_thin_image(self):
        import struct
        helper = self.app / f"Contents/Library/LaunchServices/{HELPER_ID}"
        helper.write_bytes(struct.pack(">7I", 0xCAFEBABE, 1, 0x0100000C, 0, 0, 28, 0))
        self.assertRefused("not a readable Mach-O")

    def test_an_embedded_decoder_override_must_match_the_derived_requirement(self):
        helper = self.app / f"Contents/Library/LaunchServices/{HELPER_ID}"
        helper.write_bytes(blessed_helper({
            "OMARCHY_CLIENT_CODE_SIGNING_REQUIREMENT": team_requirement(APP_ID),
            "OMARCHY_RESTORE_IMAGE_REQUIREMENT": "never",
        }))
        self.assertRefused("embedded decoder requirement")

    def test_a_developer_id_app_requires_both_component_signatures(self):
        template = self.recovery_template()
        decoder = self.app / "Contents/Helpers/omarchy-restore-image"
        requirements = {str(template): guard.developer_id_requirement(guard.RECOVERY_IDENTIFIER, TEAM),
                        str(decoder): guard.developer_id_requirement(DECODER_ID, TEAM)}

        def codesign(args, **kwargs):
            if "--display" in args:
                signature = "Authority=Developer ID Application: Fixture" if args[-1] == signed else "Signature=adhoc"
                return subprocess.CompletedProcess(args, 0, stderr=signature)
            if "--verify" in args:
                self.assertIn("-R=" + requirements[args[-1]], args)
                return subprocess.CompletedProcess(args, int(args[-1] in rejected))
            return subprocess.CompletedProcess(args, 0, stdout=b"")

        with patch.object(shutil, "which", return_value="codesign"), patch.object(subprocess, "run", codesign):
            signed, rejected = str(self.app), set()
            self.assertEqual(self.findings(), [])
            rejected = set(requirements)
            findings = self.findings()
            for component in ("Recovery template", "restore-image decoder"):
                self.assertTrue(any(f"{component} does not satisfy" in finding for finding in findings), findings)
            signed = None
            self.assertEqual(self.findings(), [])

    def test_the_recovery_template_may_not_link_cryptokit(self):
        # #103: older M1/M2 Recovery stubs cannot load CryptoTokenKit.
        app = self.recovery_template()
        executable = app / "Contents/MacOS/OmarchyRecovery"
        executable.write_bytes(b"unreadable")
        self.assertRefused("Recovery executable is not a readable Mach-O")
        libsystem = (0xC, "/usr/lib/libSystem.B.dylib")
        executable.write_bytes(macho(libraries=(libsystem,)))
        self.assertEqual(self.findings(), [])
        for framework in ("CryptoKit", "CryptoTokenKit"):
            path = f"/System/Library/Frameworks/{framework}.framework/Versions/A/{framework}"
            for kind, cmd in (("load", 0xC), ("weak", 0x80000018), ("re-export", 0x8000001F),
                              ("lazy", 0x20), ("upward", 0x80000023)):
                with self.subTest(framework=framework, kind=kind):
                    executable.write_bytes(macho(libraries=(libsystem, (cmd, path))))
                    self.assertRefused(f"the Recovery executable links {framework}")

    def test_the_derived_requirements_match_the_helper(self):
        # RestoreImageHelper.developerIDRequirement and RecoveryTemplateIdentity.developerIDRequirement.
        sources = GUARD.parents[2] / "Sources/OmarchyAppleInstaller"
        swift = (sources / "RecoveryAccountHandoff.swift").read_text()
        identity = (sources / "HelperCodeSigningIdentity.swift").read_text()
        self.assertIn(f'static let identifier = "{guard.RECOVERY_IDENTIFIER}"', swift)
        for field in ("certificate 1[field.1.2.840.113635.100.6.2.6]",
                      "certificate leaf[field.1.2.840.113635.100.6.1.13]"):
            self.assertIn(field, guard.developer_id_requirement("x", TEAM))
            self.assertIn(field, identity)

    def test_recovery_preview_or_foreign_bundle_is_rejected(self):
        app = self.recovery_template()
        for key, bad in (("OmarchyRecoveryBuildMode", "preview"), ("CFBundleIdentifier", "invalid.foreign")):
            path = app / "Contents/Info.plist"
            before = path.read_bytes()
            info = plistlib.loads(before)
            info[key] = bad
            self.write_plist(path, info)
            self.assertRefused('invalid Recovery template ' + key)
            path.write_bytes(before)

    def test_recovery_template_may_not_contain_an_installations_configuration(self):
        app = self.recovery_template()
        (app / "Contents/Resources/install-config.json").write_text('{}')
        self.assertRefused('installation-specific install-config.json')

    def test_recovery_binary_contents_are_still_scanned(self):
        app = self.recovery_template()
        (app / "Contents/MacOS/OmarchyRecovery").write_bytes(b'<key>get-task-allow</key>')
        self.assertRefused('get-task-allow')

    def test_an_unexpected_nested_app_does_not_get_recovery_treatment(self):
        app = self.recovery_template()
        app.rename(self.app / "Contents/Resources/Unexpected.app")
        self.assertRefused('bundle identifier')

    def test_an_app_without_its_decoder_or_with_other_helpers_is_refused(self) -> None:
        decoder = self.app / "Contents/Helpers/omarchy-restore-image"
        decoder.write_bytes(b"#!/bin/sh\n")
        self.assertRefused("omarchy-restore-image is not a Mach-O executable")
        decoder.unlink()
        self.assertRefused("the restore-image decoder, is missing")
        decoder.symlink_to("/usr/bin/true")
        self.assertRefused("the restore-image decoder, is missing")
        decoder.unlink()
        decoder.write_bytes(b"\xcf\xfa\xed\xfe" + b"\0" * 64)
        (self.app / "Contents/Helpers/other-tool").write_bytes(b"\xcf\xfa\xed\xfe")
        self.assertRefused("Contents/Helpers/other-tool is not the restore-image decoder")

    def vm_kit(self) -> Path:
        kit = self.app / "Contents/Helpers/TryOmarchyKit.bundle"
        (kit / "Contents/MacOS").mkdir(parents=True)
        (kit / "Contents/Resources/guest").mkdir(parents=True)
        self.write_plist(kit / "Contents/Info.plist",
                         {"CFBundleExecutable": "omarchy-vm-helper", "CFBundlePackageType": "BNDL"})
        (kit / "Contents/MacOS/omarchy-vm-helper").write_bytes(b"kit helper fixture")
        (kit / "Contents/Resources/kit.json").write_text('{"format": 1}')
        (kit / "Contents/Resources/guest/download.json").write_text("{}")
        return kit

    def test_the_try_omarchy_kit_is_accepted_beside_the_decoder(self) -> None:
        self.vm_kit()
        self.assertEqual([], [finding for finding in self.findings() if "Helpers" in finding])

    def test_a_kit_with_a_daemon_or_no_download_manifest_is_refused(self) -> None:
        kit = self.vm_kit()
        (kit / "Contents/Library/LaunchDaemons").mkdir(parents=True)
        self.assertRefused("the Try Omarchy kit carries a launch daemon")
        (kit / "Contents/Resources/guest/download.json").unlink()
        self.assertRefused("the Try Omarchy kit carries no image download manifest")
        (kit / "Contents/Resources/kit.json").write_text('{"format": 2}')
        self.assertRefused("the Try Omarchy kit has no format 1 kit.json")

    def test_a_kit_with_a_bundle_identity_is_refused(self) -> None:
        self.vm_kit()
        for key in ("CFBundleIdentifier", "CFBundleName", "CFBundleDisplayName"):
            with self.subTest(key=key):
                self.edit_plist("Contents/Helpers/TryOmarchyKit.bundle/Contents/Info.plist",
                                lambda value: value.update({key: "dev.tryomarchy.kit"}))
                self.assertRefused("the Try Omarchy kit has a bundle identity of its own")
                self.edit_plist("Contents/Helpers/TryOmarchyKit.bundle/Contents/Info.plist",
                                lambda value: value.pop(key))
        self.edit_plist("Contents/Helpers/TryOmarchyKit.bundle/Contents/Info.plist",
                        lambda value: value.update(CFBundleExecutable="Try Omarchy"))
        self.assertRefused("the Try Omarchy kit's Info.plist does not name its helper")

    def test_the_kits_networking_job_must_name_the_kits_daemon(self) -> None:
        kit = self.vm_kit()
        job = self.app / "Contents/Library/LaunchDaemons/dev.tryomarchy.kit.network.plist"
        program = "Contents/Helpers/TryOmarchyKit.bundle/Contents/MacOS/omarchy-network-daemon"
        self.write_plist(job, {"Label": "dev.tryomarchy.kit.network", "BundleProgram": program})
        self.assertRefused("the Try Omarchy kit's networking job does not name the kit's daemon")
        (kit / "Contents/MacOS/omarchy-network-daemon").write_bytes(b"daemon fixture")
        self.assertEqual([], [finding for finding in self.findings() if "LaunchDaemons" in finding or "job" in finding])
        self.write_plist(job, {"Label": "dev.tryomarchy.kit.network", "BundleProgram": program, "UserName": "root"})
        self.assertRefused("the Try Omarchy kit's networking job sets keys other than")
        self.write_plist(job, {"Label": "dev.tryomarchy.kit.network", "BundleProgram": "Contents/MacOS/other"})
        self.assertRefused("the Try Omarchy kit's networking job does not name the kit's daemon")
        self.write_plist(self.app / "Contents/Library/LaunchDaemons/other.plist", {"Label": "other"})
        self.assertRefused("Contents/Library/LaunchDaemons/other.plist is not a job this app registers")

    def test_the_old_kit_app_is_not_a_kit(self) -> None:
        kit = self.vm_kit()
        kit.rename(self.app / "Contents/Helpers/Try Omarchy Kit.app")
        self.assertRefused("Contents/Helpers/Try Omarchy Kit.app is not the restore-image decoder")

    def test_an_engine_with_its_own_native_tool_is_refused(self) -> None:
        # The 2.3.0 notarization failure: engine .50 carried the ad hoc
        # signed decoder in bin/, out of the release signing's reach.
        self.write_engine({"./main.py": b"print('engine')\n",
                           "./bin/omarchy-restore-image": b"\xcf\xfa\xed\xfe" + b"\0" * 64})
        self.assertRefused("bin/omarchy-restore-image: a Mach-O that is not part of the authenticated runtime")

    def test_an_engine_whose_runtime_binary_changed_is_refused(self) -> None:
        runtime = "Frameworks/Python.framework/Versions/3.13/bin/python3.13"
        self.write_engine({"./" + runtime: b"\xca\xfe\xba\xbe" + b"\0" * 64})
        self.assertRefused(f"{runtime}: differs from the authenticated runtime")

    def test_a_cdhash_pinned_decoder_requirement_is_refused(self) -> None:
        path = f"Contents/Library/LaunchDaemons/{HELPER_ID}.plist"
        self.edit_plist(path, lambda value: value["EnvironmentVariables"].update(
            OMARCHY_RESTORE_IMAGE_REQUIREMENT=f'identifier "{DECODER_ID}" and cdhash H"{"a" * 40}"'))
        self.assertRefused("decoder requirement")
        self.edit_plist(path, lambda value: value["EnvironmentVariables"].update(
            OMARCHY_RESTORE_IMAGE_REQUIREMENT=team_requirement(DECODER_ID)))
        self.assertRefused("decoder requirement")  # any Apple certificate of the team (TN3127)
        developer_id = (f'anchor apple generic and identifier "{DECODER_ID}" '
                        'and certificate 1[field.1.2.840.113635.100.6.2.6] '
                        'and certificate leaf[field.1.2.840.113635.100.6.1.13] '
                        f'and certificate leaf[subject.OU] = "{TEAM}"')
        self.edit_plist(path, lambda value: value["EnvironmentVariables"].update(
            OMARCHY_RESTORE_IMAGE_REQUIREMENT=developer_id))
        self.assertEqual(self.findings(), [])

    def test_a_public_app_is_clean(self) -> None:
        self.assertEqual(self.findings(), [])

    def test_the_command_exits_zero_for_a_clean_app_and_one_for_a_finding(self) -> None:
        run = [sys.executable, str(GUARD), str(self.app)]
        self.assertEqual(subprocess.run(run, capture_output=True).returncode, 0)
        (self.app / "Contents/Resources/debug.entitlements").write_bytes(
            b"<plist><dict><key>com.apple.security.get-task-allow</key><true/></dict></plist>")
        refused = subprocess.run(run, capture_output=True, text=True)
        self.assertEqual(refused.returncode, 1)
        self.assertIn("get-task-allow", refused.stderr)

    def test_get_task_allow_in_an_entitlements_plist_is_refused(self) -> None:
        (self.app / "Contents/Resources/app.entitlements").write_bytes(
            b"<plist><dict><key>get-task-allow</key><true/></dict></plist>")
        self.assertRefused("get-task-allow")

    def test_get_task_allow_in_a_signature_blob_is_refused(self) -> None:
        binary = self.app / "Contents/MacOS/OmarchyAppleInstallerApp"
        binary.write_bytes(binary.read_bytes() + b"\x30\x1d\x0c\x0eget-task-allow\x01\x01\xff")
        self.assertRefused("get-task-allow")

    def test_get_task_allow_in_a_binary_plist_is_refused(self) -> None:
        (self.app / "Contents/Resources/app.entitlements").write_bytes(
            plistlib.dumps({"com.apple.security.get-task-allow": True}, fmt=plistlib.FMT_BINARY))
        self.assertRefused("get-task-allow")

    @unittest.skipUnless(shutil.which("cc") and shutil.which("codesign"), "needs cc and codesign (macOS)")
    def test_get_task_allow_signed_into_an_archived_binary_is_refused(self) -> None:
        work = Path(self.temp.name)
        (work / "tool.c").write_text("int main(void) { return 0; }\n")
        (work / "debug.plist").write_bytes(plistlib.dumps({"com.apple.security.get-task-allow": True}))
        subprocess.run(["cc", "-o", str(work / "tool"), str(work / "tool.c")], check=True)
        subprocess.run(["codesign", "--force", "--sign", "-", "--entitlements", str(work / "debug.plist"),
                        str(work / "tool")], check=True, capture_output=True)
        self.write_engine({"bin/tool": (work / "tool").read_bytes()})
        self.assertRefused("installer-test.tar.gz!bin/tool: a get-task-allow entitlement in its signature")

    def test_a_symlinked_release_input_is_refused(self) -> None:
        release = self.app / "Contents/Resources/Release"
        (release / "trust-root.ed25519.pub").rename(Path(self.temp.name) / "key")
        os.symlink(Path(self.temp.name) / "key", release / "trust-root.ed25519.pub")
        self.assertRefused("a symbolic link Release/trust-root.ed25519.pub")

    def test_the_lab_catalog_key_as_trust_root_is_refused(self) -> None:
        self.set_trust_root(guard.LAB_CATALOG_KEY.read_bytes())
        self.assertRefused("the lab catalog key")
        self.assertRefused("the lab catalog key's fingerprint")

    def test_the_lab_catalog_key_in_hex_anywhere_is_refused(self) -> None:
        (self.app / "Contents/Resources/notes.txt").write_text(guard.LAB_CATALOG_KEY.read_bytes().hex())
        self.assertRefused("the lab catalog key (hex)")

    def test_the_test_candidate_key_is_refused(self) -> None:
        policy = json.loads((guard.CANDIDATE_TRUST / "policy.json").read_text())
        (self.app / "Contents/Resources/keys.txt").write_text(policy["primary_fingerprint"])
        self.assertRefused("the test candidate key's fingerprint")

    def test_a_lab_host_name_in_a_binary_is_refused(self) -> None:
        binary = self.app / "Contents/MacOS/OmarchyAppleInstallerApp"
        binary.write_bytes(binary.read_bytes() + b"\0ssh lab@omarchy-m2-max.local\0")
        self.assertRefused("a lab host name")

    def test_the_lab_thunderbolt_network_is_refused(self) -> None:
        (self.app / "Contents/Resources/hosts").write_text("10.77.0.2 builder\n")
        self.assertRefused("a lab host name")

    def test_an_ssh_public_key_is_refused(self) -> None:
        (self.app / "Contents/Resources/access").write_text(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeFakeFakeFakeFakeFakeFakeFake lab@m4\n")
        self.assertRefused("lab access (ssh-ed25519")

    def test_an_authorized_keys_file_is_refused(self) -> None:
        (self.app / "Contents/Resources/authorized_keys").write_text("\n")
        self.assertRefused("a lab access file")

    def test_lab_access_inside_the_bundled_engine_is_refused(self) -> None:
        self.write_engine({"etc/sudoers.d/omarchy-lab": b"lab ALL=(ALL) NOPASSWD: ALL\n"})
        self.assertRefused("installer-test.tar.gz!etc/sudoers.d/omarchy-lab: a lab file")
        self.assertRefused("lab access (NOPASSWD)")

    def test_a_private_test_profile_is_refused(self) -> None:
        self.edit_plist("Contents/Info.plist", lambda info: info.update(OmarchyPrivatePlainTest=True))
        self.assertRefused("private test profile flag")

    def test_a_sealed_catalog_is_refused(self) -> None:
        (self.app / "Contents/Resources/Release/catalog.json").write_text("{}")
        self.assertRefused("a sealed private input Release/catalog.json")

    def test_another_bundle_identifier_is_refused(self) -> None:
        self.edit_plist("Contents/Info.plist", lambda info: info.update(CFBundleIdentifier=f"{APP_ID}.lab"))
        self.assertRefused("bundle identifier")

    def test_an_identifier_only_helper_requirement_is_refused(self) -> None:
        self.set_trust_root(bytes(range(1, 33)), helper_code_signing_requirement=f'identifier "{HELPER_ID}"')
        self.assertRefused("release.json's helper requirement")

    def test_a_cdhash_pinned_helper_requirement_is_refused(self) -> None:
        self.edit_plist("Contents/Info.plist", lambda info: info.update(
            SMPrivilegedExecutables={HELPER_ID: f'identifier "{HELPER_ID}" and cdhash H"{"0" * 40}"'}))
        self.assertRefused("SMPrivilegedExecutables")

    def test_a_switched_off_client_check_is_refused(self) -> None:
        self.edit_plist(f"Contents/Library/LaunchDaemons/{HELPER_ID}.plist", lambda daemon: daemon.update(
            EnvironmentVariables={"OMARCHY_CLIENT_CODE_SIGNING_REQUIREMENT": "never"}))
        self.assertRefused("client requirement")

    def test_a_catalog_outside_the_catalog_base_is_refused(self) -> None:
        self.set_trust_root(bytes(range(1, 33)), channels={
            "edge": {"catalog_url": "https://example.invalid/catalog-edge.signed.json"}})
        self.assertRefused("the edge catalog")

    def test_the_stopgap_catalogs_are_accepted(self) -> None:
        stopgap = f"https://github.com/{VALUES['INSTALLER_CATALOG_STOPGAP_REPO']}/releases/download"
        self.set_trust_root(bytes(range(1, 33)), channels={
            c: {"catalog_url": f"{stopgap}/catalog-{c}/catalog-{c}.signed.json"} for c in ("stable", "rc", "edge")})
        self.assertEqual(self.findings(), [])

    def test_another_channels_stopgap_catalog_is_refused(self) -> None:
        stopgap = f"https://github.com/{VALUES['INSTALLER_CATALOG_STOPGAP_REPO']}/releases/download"
        base = VALUES["INSTALLER_CATALOG_BASE"]
        self.set_trust_root(bytes(range(1, 33)), channels={
            "stable": {"catalog_url": f"{stopgap}/catalog-edge/catalog-edge.signed.json"},
            "rc": {"catalog_url": f"{base}/catalog-rc.signed.json"},
            "edge": {"catalog_url": f"{base}/catalog-edge.signed.json"}})
        self.assertRefused("the stable catalog")

    def test_a_catalog_on_another_github_repository_is_refused(self) -> None:
        base = VALUES["INSTALLER_CATALOG_BASE"]
        self.set_trust_root(bytes(range(1, 33)), channels={
            "stable": {"catalog_url": f"{base}/catalog-stable.signed.json"},
            "rc": {"catalog_url": f"{base}/catalog-rc.signed.json"},
            "edge": {"catalog_url": "https://github.com/someone/fork/releases/download/catalog-edge/catalog-edge.signed.json"}})
        self.assertRefused("the edge catalog")

    def test_an_unpinned_trust_root_is_refused(self) -> None:
        self.set_trust_root(bytes(range(1, 33)), trust_root_fingerprint="sha256:" + "0" * 64)
        self.assertRefused("does not pin the bundled trust root")

    def test_symbolic_links_are_not_followed(self) -> None:
        os.symlink("/", self.app / "Contents/Resources/root")
        self.assertEqual(self.findings(), [])


if __name__ == "__main__":
    unittest.main()
