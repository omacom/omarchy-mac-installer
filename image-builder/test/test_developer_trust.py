#!/usr/bin/env python3
"""Developer images only: a set signed by a separate developer key is taken with explicit developer
trust alone, and the macOS VM stack only from such a set when the build asks for it."""
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fixtures  # noqa: E402

c = fixtures.candidate_set
FOREIGN = "(?:invalid signature|unapproved signer)"
PLATFORM = {"omarchy-mac-boot": ("example/omarchy-mac-pkgs", fixtures.PLATFORM_SOURCE)}


class DeveloperTrustTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if shutil.which("gpgv") is None or shutil.which("gpg") is None:
            raise RuntimeError("gpg and gpgv (GnuPG) are not on PATH; image-builder/test/all needs GnuPG")
        tmp = tempfile.TemporaryDirectory()
        cls.base = Path(tmp.name)

        def cleanup():
            for path in cls.base.rglob("*"):
                if path.is_dir() and not path.is_symlink():
                    path.chmod(0o700)
            tmp.cleanup()
        cls.addClassCleanup(cleanup)
        fixtures.class_signers(cls, cls.base, production=(None, {}),
                               developer=("Developer <developer@developer.invalid>", {}),
                               stranger=("Stranger <stranger@example.invalid>", {}))
        cls.trust = fixtures.developer_trust(cls.base / "developer-trust", cls.developer)
        cls.runtime_trust = fixtures.developer_trust(cls.base / "runtime-trust", cls.developer, vm=False)
        cls.runtime_set = cls.base / "runtime-set"
        cls.runtime_receipt = fixtures.make_set(cls.runtime_set, cls.developer, developer=True,
                                                source_repository="example/omarchy-mac", platform_sources=PLATFORM)
        cls.vm_set = cls.base / "vm-set"
        cls.vm_receipt = fixtures.make_set(cls.vm_set, cls.developer, developer=True, vm=True,
                                           source_repository="example/omarchy-mac", platform_sources=PLATFORM)

    def setUp(self):
        self.work = Path(tempfile.mkdtemp(dir=self.base))
        self.count = 0

    def output(self):
        self.count += 1
        return self.work / f"output-{self.count}"

    def verify(self, directory, receipt, developer=None, macos_vm=False, trust=None):
        return c.snapshot(directory, self.output(), receipt, fixtures.SOURCE, None, trust or self.production.trust,
                          developer, macos_vm)

    def variant(self, signer=None, **options):
        self.count += 1
        directory = self.work / f"variant-{self.count}"
        options.setdefault("developer", True)
        return directory, fixtures.make_set(directory, signer or self.developer, **options)

    def vm_variant(self, **options):
        return self.variant(vm=True, source_repository="example/omarchy-mac", platform_sources=PLATFORM, **options)

    def trust_variant(self, signer=None, **options):
        self.count += 1
        return fixtures.developer_trust(self.work / f"trust-{self.count}", signer or self.developer, **options)

    def refused(self, pattern, directory, receipt, developer=None, macos_vm=False, errors=ValueError):
        with self.assertRaisesRegex(errors, pattern):
            self.verify(directory, receipt, developer, macos_vm)

    def test_a_developer_runtime_set_is_taken_with_explicit_developer_trust(self):
        for trust in (self.runtime_trust, self.trust):
            with self.subTest(trust=trust.name):
                summary = self.verify(self.runtime_set, self.runtime_receipt, trust)
                self.assertEqual(summary["signer"], self.developer.fingerprint)
                self.assertEqual(summary["developer_trust"]["fingerprint"], self.developer.fingerprint)
                self.assertTrue(summary["developer_trust"]["developer_only"])
                self.assertEqual(summary["developer_trust"]["policy_sha256"], c.digest(trust / "policy.json"))
                self.assertEqual(summary["developer_trust"]["key_sha256"], c.digest(trust / "public.asc"))
                self.assertNotIn("macos_vm", summary)
                origins = {p["name"]: (p["origin"], p.get("source_commit")) for p in summary["packages"]}
                self.assertEqual(origins["omarchy"], ("commit", fixtures.SOURCE))
                self.assertEqual(origins["omarchy-mac-boot"],
                                 ("platform " + fixtures.PLATFORM_SOURCE, fixtures.PLATFORM_SOURCE))

    def test_a_developer_set_with_the_macos_vm_stack(self):
        summary = self.verify(self.vm_set, self.vm_receipt, self.trust, True)
        groups = {p["name"]: p["group"] for p in summary["packages"]}
        self.assertEqual(groups["omarchy-macos-vm"], "macos-vm")
        self.assertEqual({n for n, g in groups.items() if g == "macos-vm-staged"}, set(fixtures.VM_STAGED))
        for package in summary["packages"]:
            if package["group"].startswith("macos-vm"):
                self.assertEqual((package["source_repository"], package["source_commit"]),
                                 (fixtures.VM_REPOSITORY, fixtures.VM_SOURCE))
                self.assertRegex(package["signature_sha256"], "^[0-9a-f]{64}$")
        stack = summary["macos_vm"]
        self.assertEqual(stack["staging_directory"], "var/lib/omarchy/macos-vm/repo")
        self.assertEqual(stack["signature_directory"], "var/lib/omarchy/macos-vm/signatures")
        self.assertEqual(stack["repository_db"]["sha256"], c.digest(self.vm_set / fixtures.VM_DB))
        lines = c.record_lines(summary)
        self.assertIn(f"developer_trust_policy_sha256={c.digest(self.trust / 'policy.json')}", lines)
        self.assertIn(f"macos_vm_repository_db_sha256={stack['repository_db']['sha256']}", lines)

    def test_a_developer_set_needs_developer_trust(self):
        self.refused(FOREIGN, self.runtime_set, self.runtime_receipt)
        self.refused(FOREIGN, self.vm_set, self.vm_receipt)
        for options in (dict(developer=True), dict(developer=False, vm=True)):
            with self.subTest(**options):
                directory, receipt = self.variant(self.production, **options)
                self.refused("needs explicit developer trust", directory, receipt)

    def test_the_production_path_still_refuses_fork_repositories(self):
        directory, receipt = self.variant(self.production, developer=False, source_repository="example/omarchy-mac")
        self.refused("wrong build manifest", directory, receipt)
        directory, receipt = self.variant(self.production, developer=False, platform_sources=PLATFORM)
        self.refused("mixed package sources: omarchy-mac-boot", directory, receipt)

    def test_a_developer_manifest_must_say_developer_only(self):
        directory, receipt = self.variant(developer=False)
        self.refused('must declare "developer_only": true', directory, receipt, self.trust)

    def test_the_developer_policy_must_declare_developer_only(self):
        for value in (False, None, "true", 1):
            with self.subTest(value=value):
                def edit(policy, value=value):
                    if value is None:
                        del policy["developer_only"]
                    else:
                        policy["developer_only"] = value
                trust = self.trust_variant(edit=edit)
                self.refused('does not declare "developer_only": true', self.runtime_set, self.runtime_receipt, trust)

    def test_the_developer_policy_is_strict(self):
        cases = {
            "unknown keys: trust_all": lambda p: p.update(trust_all=True),
            "unknown keys: refused_packages": lambda p: p.update(refused_packages=[]),
            "not an omarchy-developer-trust policy": lambda p: p.update(kind="omarchy-candidate-trust"),
            "lacks label": lambda p: p.pop("label"),
            "invalid developer trust label": lambda p: p.update(label="Bad Label"),
            "invalid developer source repositories": lambda p: p.update(source_repositories=["not a repo"]),
            "invalid macOS VM stack policy": lambda p: p["macos_vm"].update(staging_directory="/etc"),
            "exactly omarchy-macos-vm": lambda p: p["macos_vm"].update(installed_packages=["omvm"]),
            "names a package twice": lambda p: p["macos_vm"]["staged_packages"].append("omvm"),
            "names production packages: linux-aurora": lambda p: p["macos_vm"]["staged_packages"].append("linux-aurora"),
            "invalid macOS VM source repositories": lambda p: p["macos_vm"].update(source_repositories=[]),
        }
        for message, edit in cases.items():
            with self.subTest(message=message):
                self.refused(message, self.runtime_set, self.runtime_receipt, self.trust_variant(edit=edit))

    def test_the_public_key_must_be_the_one_the_policy_pins(self):
        trust = self.trust_variant(edit=lambda p: p.update(public_key_sha256="0" * 64))
        self.refused("developer trust anchor checksum mismatch", self.runtime_set, self.runtime_receipt, trust)
        trust = self.trust_variant()
        (trust / "public.asc").write_bytes((self.stranger.trust / "public.asc").read_bytes())
        self.refused("developer trust anchor checksum mismatch", self.runtime_set, self.runtime_receipt, trust)

    def test_the_key_fingerprints_must_be_the_policys(self):
        trust = self.trust_variant(edit=lambda p: p.update(primary_fingerprint=self.stranger.fingerprint))
        self.refused("not the policy's primary_fingerprint", self.runtime_set, self.runtime_receipt, trust)
        trust = self.trust_variant(edit=lambda p: p.update(signing_fingerprint=self.stranger.fingerprint))
        self.refused("no signing key with the policy's signing_fingerprint", self.runtime_set, self.runtime_receipt, trust)
        trust = self.trust_variant(self.stranger)
        self.refused(FOREIGN, self.runtime_set, self.runtime_receipt, trust)

    def test_a_production_key_is_never_developer_trust(self):
        trust = self.trust_variant(self.production)
        directory, receipt = self.variant(self.production)
        self.refused("production signing key", directory, receipt, trust)
        for fingerprint in sorted(c.PRODUCTION_FINGERPRINTS):
            with self.subTest(fingerprint=fingerprint):
                trust = self.trust_variant(edit=lambda p, f=fingerprint: p.update(primary_fingerprint=f))
                self.refused("names a production signing key", self.runtime_set, self.runtime_receipt, trust)
        trust = self.trust_variant(key=(self.production.trust / "public.asc").read_bytes(),
                                   edit=lambda p: p.update(primary_fingerprint=self.developer.fingerprint))
        self.refused("the developer public key is a production key", self.runtime_set, self.runtime_receipt, trust)

    def test_the_developer_trust_is_never_the_production_directory(self):
        self.refused("is the production candidate trust", self.runtime_set, self.runtime_receipt, self.production.trust)
        self.refused("is the production candidate trust", self.runtime_set, self.runtime_receipt, c.TRUST)
        link = self.work / "trust-link"
        link.symlink_to(self.production.trust)
        self.refused("is not a directory", self.runtime_set, self.runtime_receipt, link)
        self.refused("is not a directory", self.runtime_set, self.runtime_receipt, self.work / "missing")
        trust = self.trust_variant()
        (trust / "policy.json").unlink()
        (trust / "policy.json").symlink_to(self.trust / "policy.json")
        self.refused("no regular policy.json", self.runtime_set, self.runtime_receipt, trust)

    def test_a_production_policy_carrying_developer_keys_is_refused(self):
        trust = self.work / "production-trust"
        shutil.copytree(self.production.trust, trust)
        policy = json.loads((trust / "policy.json").read_text())
        policy["macos_vm"] = fixtures.MACOS_VM_POLICY
        (trust / "policy.json").write_text(json.dumps(policy))
        with self.assertRaisesRegex(ValueError, "carries developer-only keys"):
            c.snapshot(self.runtime_set, self.output(), self.runtime_receipt, fixtures.SOURCE, None, trust)

    def test_every_file_is_signed_by_the_developer_key(self):
        directory, receipt = self.vm_variant(signers={"omvm-0.1.0.r3.g8dc2b1b-1-aarch64.pkg.tar.xz": self.stranger})
        self.refused(FOREIGN + ": omvm", directory, receipt, self.trust, True)
        directory, receipt = self.vm_variant(key_signer=self.stranger)
        self.refused(FOREIGN + ": signing.json", directory, receipt, self.trust, True)
        directory, receipt = self.vm_variant(unsigned=("omarchy-macos-vm-0.1.0-9-any.pkg.tar.xz",))
        self.refused(r"No such file or directory: .*/omarchy-macos-vm-0\.1\.0-9-any\.pkg\.tar\.xz\.sig'", directory,
                     receipt, self.trust, True, errors=FileNotFoundError)

    def test_a_tampered_archive_or_manifest(self):
        directory, receipt = self.vm_variant()
        (directory / "qemu-vmapple-10.1.50.r1b41f5f5-3-aarch64.pkg.tar.xz").write_bytes(b"changed")
        self.refused("signed file checksum mismatch", directory, receipt, self.trust, True)
        directory, receipt = self.vm_variant()
        manifest = json.loads((directory / "manifest.json").read_text())
        manifest["macos_vm"]["sources"]["omvm"] = "f" * 40
        (directory / "manifest.json").write_text(json.dumps(manifest))
        self.refused("build manifest mismatch", directory, receipt, self.trust, True)

    def test_the_repository_database_is_signed_and_untampered(self):
        directory, receipt = self.vm_variant(signers={fixtures.VM_DB: self.stranger})
        self.refused(FOREIGN + ": " + fixtures.VM_DB, directory, receipt, self.trust, True)
        directory, receipt = self.vm_variant(unsigned=(fixtures.VM_DB,))
        self.refused(r"No such file or directory: .*/omarchy-macos-vm\.db\.tar\.gz\.sig'", directory, receipt,
                     self.trust, True, errors=FileNotFoundError)
        directory, receipt = self.vm_variant()
        (directory / fixtures.VM_DB).write_bytes(b"changed")
        self.refused("not the one the set signed", directory, receipt, self.trust, True)
        directory, receipt = self.vm_variant(receipt_edit=lambda r: r.update(
            signatures=[s for s in r["signatures"] if s["file"] != fixtures.VM_DB]))
        self.refused("unexpected signed inventory", directory, receipt, self.trust, True)

    def test_the_repository_database_lists_exactly_the_staged_archives(self):
        def drop(entries):
            return {k: v for k, v in entries.items() if k != f"omvm-{fixtures.VM_VERSIONS['omvm']}"}

        def extra(entries):
            text = fixtures.desc("hook-extra", "1.0-1", "hook-extra-1.0-1-aarch64.pkg.tar.xz",
                                 self.vm_set / fixtures.VM_DB, "aarch64")
            return dict(entries, **{"hook-extra-1.0-1": text})

        def wrong_digest(entries):
            key = next(k for k in entries if k.startswith("qemu-vmapple-"))
            lines = entries[key].splitlines()
            lines[lines.index("%SHA256SUM%") + 1] = "0" * 64
            return dict(entries, **{key: "\n".join(lines) + "\n"})

        def twice(entries):
            key = next(k for k in entries if k == f"omvm-{fixtures.VM_VERSIONS['omvm']}")
            other = entries[key].replace("0.1.0.r3.g8dc2b1b-1", "0.1.0.r4.g0000000-1")
            return dict(entries, **{"omvm-0.1.0.r4.g0000000-1": other})

        def climb(entries):
            return dict(entries, **{"../escape": "%NAME%\nx\n"})

        cases = {"lists mesa-honeykrisp-vmapple, omvm-uid1-provider, qemu-vmapple, not exactly": drop,
                 "lists hook-extra": extra, "does not list the set's qemu-vmapple archive": wrong_digest,
                 "lists omvm twice": twice, "unexpected member": climb}
        for message, edit in cases.items():
            with self.subTest(message=message):
                directory, receipt = self.vm_variant(vm_db_edit=edit)
                self.refused(message, directory, receipt, self.trust, True)

    def test_the_stack_is_declared_and_asked_for_or_neither(self):
        self.refused("does not ask for it", self.vm_set, self.vm_receipt, self.trust, False)
        self.refused("carries none", self.runtime_set, self.runtime_receipt, self.trust, True)
        self.refused("needs developer trust whose policy defines it", self.vm_set, self.vm_receipt,
                     self.runtime_trust, True)
        self.refused("needs developer trust whose policy defines it", self.vm_set, self.vm_receipt, None, True)
        directory, receipt = self.variant(names=[*fixtures.VERSIONS, "omvm"], versions={"omvm": "0.1.0-1"})
        self.refused("macOS VM packages outside a declared stack: omvm", directory, receipt, self.trust)

    def test_extra_missing_and_duplicate_stack_packages(self):
        for missing in ("omvm", "omvm-uid1-provider"):
            names = [*fixtures.VERSIONS, *(n for n in fixtures.VM_VERSIONS if n != missing)]
            directory, receipt = self.vm_variant(names=names)
            self.refused(f"the macOS VM stack lacks {missing}", directory, receipt, self.trust, True)
        directory, receipt = self.vm_variant(manifest_edit=lambda m: m["macos_vm"]["sources"].update(extra=fixtures.VM_SOURCE))
        self.refused("names the macOS VM packages", directory, receipt, self.trust, True)

        def duplicate(manifest):
            manifest["packages"].append(dict(manifest["packages"][-1]))
            manifest["set_sha256"] = c.set_digest(manifest)
        directory, receipt = self.vm_variant(manifest_edit=duplicate)
        self.refused("duplicate package in the set", directory, receipt, self.trust, True)
        trust = self.trust_variant(edit=lambda p: p["macos_vm"]["staged_packages"].remove("omvm"))

        def without_omvm(manifest):
            del manifest["macos_vm"]["sources"]["omvm"]
        directory, receipt = self.vm_variant(manifest_edit=without_omvm,
                                             vm_db_edit=lambda e: {k: v for k, v in e.items() if k != f"omvm-{fixtures.VM_VERSIONS['omvm']}"})
        self.refused("omarchy-macos-vm-setup installs .*omvm.*, not the staged", directory, receipt, trust, True)

    def test_stack_and_runtime_sources_come_from_allowed_repositories_and_commits(self):
        stray = {"repository": "stranger/omarchy-mac-pkgs", "commit": fixtures.VM_SOURCE}
        directory, receipt = self.vm_variant(sources={"omvm": stray})
        self.refused("unknown macOS VM package source: omvm", directory, receipt, self.trust, True)
        other = {"repository": fixtures.VM_REPOSITORY, "commit": "f" * 40}
        directory, receipt = self.vm_variant(sources={"qemu-vmapple": other})
        self.refused("unknown macOS VM package source: qemu-vmapple", directory, receipt, self.trust, True)
        directory, receipt = self.variant(source_repository="stranger/omarchy")
        self.refused("wrong build manifest", directory, receipt, self.trust)
        directory, receipt = self.variant(platform_sources={"omarchy-mac-boot": ("stranger/omarchy-mac-pkgs",
                                                                               fixtures.PLATFORM_SOURCE)})
        self.refused("mixed package sources: omarchy-mac-boot", directory, receipt, self.trust)

    def test_a_malformed_stack_source_commit(self):
        for commit in ("xyz", "D" * 40, None):
            with self.subTest(commit=commit):
                directory, receipt = self.vm_variant(
                    manifest_edit=lambda m, c_=commit: m["macos_vm"]["sources"].update(omvm=c_))
                self.refused("invalid macOS VM source commit: omvm", directory, receipt, self.trust, True)
        directory, receipt = self.vm_variant(
            manifest_edit=lambda m: m["macos_vm"]["repository_db"].update(filename="other.db.tar.gz"))
        self.refused("is not omarchy-macos-vm's", directory, receipt, self.trust, True)

    def test_the_stack_needs_the_hook_preset_and_omarchy_mac_boot_s_marker(self):
        contents = fixtures.vm_contents()
        contents["omarchy-mac-boot"] = fixtures.default_contents()["omarchy-mac-boot"]
        directory, receipt = self.vm_variant(contents=contents)
        self.refused("does not turn the installer's macOS VM tick into its marker", directory, receipt, self.trust, True)
        contents = fixtures.vm_contents()
        del contents["omarchy-macos-vm"]["usr/lib/systemd/system-preset/80-omarchy-macos-vm.preset"]
        directory, receipt = self.vm_variant(contents=contents)
        self.refused("ships no usr/lib/systemd/system-preset/80-omarchy-macos-vm.preset", directory, receipt,
                     self.trust, True)

    def test_a_revoked_expired_or_unusable_developer_key(self):
        expired = fixtures.Signer(self.work / "expired", "Expired <expired@developer.invalid>", expired=True)
        self.addCleanup(expired.close)
        directory, receipt = self.variant(expired)
        self.refused("the developer public key is revoked, expired or invalid", directory, receipt,
                     self.trust_variant(expired))
        revoked = fixtures.Signer(self.work / "revoked", "Revoked <revoked@developer.invalid>")
        self.addCleanup(revoked.close)
        directory, receipt = self.variant(revoked)
        self.assertEqual(self.verify(directory, receipt, self.trust_variant(revoked))["signer"], revoked.fingerprint)
        revoked.revoke()
        self.refused("the developer public key is revoked, expired or invalid", directory, receipt,
                     self.trust_variant(revoked))
        both = (self.developer.trust / "public.asc").read_bytes() + (self.stranger.trust / "public.asc").read_bytes()
        self.refused("the developer public key file holds no single public key", self.runtime_set, self.runtime_receipt,
                     self.trust_variant(key=both))
        encrypting = fixtures.Signer(self.work / "encrypting", "Encrypting <encrypting@developer.invalid>",
                                     subkey="encrypt")
        self.addCleanup(encrypting.close)
        directory, receipt = self.variant(encrypting)
        self.refused("no signing key with the policy's signing_fingerprint", directory, receipt,
                     self.trust_variant(encrypting, edit=lambda p: p.update(signing_fingerprint=encrypting.subkey)))

    def test_a_separate_signing_subkey_through_staging_and_the_first_boot_gate(self):
        subkeyed = fixtures.Signer(self.work / "subkeyed", "Subkeyed <subkeyed@developer.invalid>", subkey="sign")
        self.addCleanup(subkeyed.close)
        self.assertNotEqual(subkeyed.fingerprint, subkeyed.signing_fingerprint)
        trust = self.trust_variant(subkeyed)
        directory, receipt = self.vm_variant(signer=subkeyed)
        candidates = self.output()
        summary = c.snapshot(directory, candidates, receipt, fixtures.SOURCE, None, self.production.trust, trust, True)
        self.assertEqual(summary["signer"], subkeyed.fingerprint)
        c.stage_macos_vm(candidates, self.setup_root(candidates), trust, chown=False)
        swapped = self.trust_variant(subkeyed, edit=lambda p: p.update(primary_fingerprint=subkeyed.signing_fingerprint,
                                                                       signing_fingerprint=subkeyed.fingerprint))
        self.refused("not the policy's primary_fingerprint", directory, receipt, swapped, True)

    def test_a_developer_trust_file_hard_linked_to_the_production_one(self):
        trust = self.trust_variant()
        (trust / "public.asc").unlink()
        os.link(self.production.trust / "public.asc", trust / "public.asc")
        self.refused("the developer trust's public.asc is the production one", self.runtime_set, self.runtime_receipt,
                     trust)

    def test_a_staged_archive_name_the_setup_does_not_take(self):
        directory, receipt = self.vm_variant(versions={"omvm": "r12.gabcdef-1"})
        self.refused("omvm is staged as omvm-r12.gabcdef-1-aarch64.pkg.tar.xz, a name "
                     "/usr/lib/omarchy-macos-vm/omarchy-macos-vm-setup does not take", directory, receipt, self.trust, True)

    def test_a_policy_must_stage_exactly_what_the_setup_installs(self):
        for case, edit in (("without omvm", lambda p: p["macos_vm"]["staged_packages"].remove("omvm")),
                           ("with another", lambda p: p["macos_vm"]["staged_packages"].append("other-tool"))):
            with self.subTest(case):
                trust = self.trust_variant(edit=edit)
                with self.assertRaisesRegex(ValueError, "omarchy-macos-vm-setup installs mesa-honeykrisp-vmapple, "
                                                        "omvm, omvm-uid1-provider, qemu-vmapple, not the staged"):
                    c.developer_trust(trust, self.production.trust)
                status, out, err = self.run_main("developer-trust", "--developer-trust", str(trust))
                self.assertEqual(status, 1)
                self.assertNotIn("macos_vm=true", out)
                self.assertIn("not the staged", err)

    def test_an_import_record_that_is_not_an_object(self):
        for text in ("[]", "null", '"set"'):
            with self.subTest(text=text):
                candidates = self.work / f"candidates-{self.count}"
                self.count += 1
                candidates.mkdir()
                (candidates / "import.json").write_text(text)
                for call in (lambda: c.first_boot_contract(candidates),
                             lambda: c.stage_macos_vm(candidates, self.work, self.trust, chown=False)):
                    with self.assertRaisesRegex(ValueError, "the set's import record is not a JSON object"):
                        call()
                status, _, err = self.run_main("first-boot-contract", "--candidates", str(candidates))
                self.assertEqual(status, 1)
                self.assertIn("the set's import record is not a JSON object", err)

    def test_the_contract_pins_the_receipt_and_manifest_the_set_was_imported_with(self):
        candidates = self.output()
        c.snapshot(self.vm_set, candidates, self.vm_receipt, fixtures.SOURCE, None, self.production.trust, self.trust, True)
        summary = json.loads((candidates / "import.json").read_text())
        pins = c.first_boot_contract(candidates)["pins"]
        self.assertEqual((pins["signing.json"], pins["manifest.json"]),
                         (summary["receipt_sha256"], summary["manifest_sha256"]))
        for name in ("signing.json", "manifest.json"):
            with self.subTest(name=name):
                changed = self.work / f"changed-{name}"
                shutil.copytree(candidates, changed)
                changed.chmod(0o755)
                (changed / name).chmod(0o644)
                (changed / name).write_bytes((changed / name).read_bytes() + b" ")
                with self.assertRaisesRegex(ValueError, "signing.json or manifest.json is not the one it was imported with"):
                    c.first_boot_contract(changed)

    def setup_root(self, candidates, name="root"):
        """An image root with the hook's setup unit installed, as staging needs it."""
        root = self.work / name
        unit = c.first_boot_contract(candidates)["unit"]
        fixtures.write(root, f"{c.SYSTEM_UNITS}/{unit}", fixtures.VM_UNIT % (b"setup", b"omarchy-macos-vm-setup"))
        return root

    def test_staging_puts_the_archives_and_database_beside_the_first_boot_gate(self):
        candidates = self.output()
        c.snapshot(self.vm_set, candidates, self.vm_receipt, fixtures.SOURCE, None, self.production.trust, self.trust, True)
        root = self.setup_root(candidates)
        staged = c.stage_macos_vm(candidates, root, self.trust, chown=False)
        repo, signatures = root / c.MACOS_VM_REPO, root / c.MACOS_VM_SIGNATURES
        summary = json.loads((candidates / "import.json").read_text())
        archives = {p["filename"] for p in summary["packages"] if p["group"] == "macos-vm-staged"} | {fixtures.VM_DB}
        self.assertEqual({p.name for p in repo.iterdir()}, archives)
        self.assertEqual({p.name for p in signatures.iterdir()}, {name + ".sig" for name in archives})
        self.assertEqual(len(staged), 2 * len(archives) + 1 + len(c.FIRST_BOOT_FILES) + 1)
        self.assertEqual(summary["macos_vm"]["setup_unit"], "omarchy-macos-vm-setup.service")
        self.assertTrue((root / c.dropin_path("omarchy-macos-vm-setup.service")).is_file())
        for name in archives:
            self.assertEqual((repo / name).read_bytes(), (candidates / name).read_bytes())
            self.assertEqual((repo / name).stat().st_mode & 0o777, 0o644)
        self.assertEqual(repo.stat().st_mode & 0o777, 0o755)
        with self.assertRaisesRegex(ValueError, "already exists"):
            c.stage_macos_vm(candidates, root, self.trust, chown=False)
        runtime = self.output()
        c.snapshot(self.runtime_set, runtime, self.runtime_receipt, fixtures.SOURCE, None, self.production.trust,
                   self.trust)
        with self.assertRaisesRegex(ValueError, "no developer macOS VM stack"):
            c.stage_macos_vm(runtime, self.work, self.trust, chown=False)
        changed = self.work / "changed"
        shutil.copytree(candidates, changed)
        changed.chmod(0o755)
        target = changed / next(iter(sorted(archives - {fixtures.VM_DB})))
        target.chmod(0o644)
        target.write_bytes(b"changed")
        other = self.setup_root(candidates, "other-root")
        with self.assertRaisesRegex(ValueError, "is not the archive the set signed"):
            c.stage_macos_vm(changed, other, self.trust, chown=False)
        self.assertFalse((other / "var/lib/omarchy/macos-vm/repo" / target.name).exists())

    def test_staging_refuses_a_root_the_first_boot_gate_refuses(self):
        candidates = self.output()
        c.snapshot(self.vm_set, candidates, self.vm_receipt, fixtures.SOURCE, None, self.production.trust, self.trust, True)
        root = self.setup_root(candidates)
        root.chmod(0o775)
        with self.assertRaisesRegex(ValueError, "the first-boot verifier refuses the staged macOS VM stack: "
                                                "omarchy-developer-verify: refused: / is writable by others"):
            c.stage_macos_vm(candidates, root, self.trust, chown=False)

    def test_the_shipped_example_is_the_schema_and_trusts_nothing_as_is(self):
        example = json.loads((fixtures.ROOT / "builder/developer-trust/policy.example.json").read_text())
        self.assertEqual(example["macos_vm"], fixtures.MACOS_VM_POLICY)
        trust = self.work / "example"
        trust.mkdir()
        shutil.copy(self.trust / "public.asc", trust / "public.asc")
        (trust / "policy.json").write_text(json.dumps(example))
        self.refused("developer trust anchor checksum mismatch", self.runtime_set, self.runtime_receipt, trust)
        filled = dict(example, primary_fingerprint=self.developer.fingerprint, signing_fingerprint=self.developer.fingerprint,
                      public_key_sha256=c.digest(trust / "public.asc"))
        (trust / "policy.json").write_text(json.dumps(filled))
        self.assertEqual(self.verify(self.vm_set, self.vm_receipt, trust, True)["signer"], self.developer.fingerprint)

    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = c.main(list(argv))
        return status, out.getvalue(), err.getvalue()

    def test_the_command_line_needs_developer_trust_for_the_stack(self):
        status, _, err = self.run_main("describe", "--input", str(self.vm_set), "--macos-vm")
        self.assertEqual(status, 1)
        self.assertIn("--macos-vm needs --developer-trust", err)
        status, _, err = self.run_main("describe", "--input", str(self.vm_set))
        self.assertEqual(status, 1)
        self.assertRegex(err, FOREIGN + ": ")
        status, out, err = self.run_main("describe", "--input", str(self.vm_set), "--developer-trust", str(self.trust),
                                         "--macos-vm")
        self.assertEqual(status, 0, err)
        self.assertIn(f"signer={self.developer.fingerprint}", out)
        self.assertIn(f"developer_trust_key_sha256={c.digest(self.trust / 'public.asc')}", out)
        self.assertIn("macos_vm_repository_db_sha256=", out)
        status, out, err = self.run_main("developer-trust", "--developer-trust", str(self.trust))
        self.assertEqual(status, 0, err)
        self.assertIn(f"fingerprint={self.developer.fingerprint}", out)
        self.assertIn("macos_vm=true", out)
        status, _, err = self.run_main("developer-trust", "--developer-trust", str(c.TRUST))
        self.assertEqual(status, 1)
        self.assertIn("production candidate trust", err)


class RecordParsingTest(unittest.TestCase):
    """The repository database's entries and gpg's colon records, read strictly and decoded explicitly."""
    HELLO = "hello-1.0-1"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        archive = self.work / "hello-1.0-1-aarch64.pkg.tar.xz"
        archive.write_bytes(b"inert archive bytes")
        self.desc = fixtures.desc("hello", "1.0-1", archive.name, archive, "aarch64")

    def db(self, members):
        """A repository database of MEMBERS ({name: bytes, or None for a directory})."""
        path = self.work / "test.db.tar.gz"
        with tarfile.open(path, "w:gz") as archive:
            for name, data in members.items():
                info = tarfile.TarInfo(name)
                if data is None:
                    info.type, info.mode = tarfile.DIRTYPE, 0o755
                    archive.addfile(info)
                else:
                    info.size = len(data)
                    archive.addfile(info, io.BytesIO(data))
        return path

    def test_every_repository_entry_has_a_desc(self):
        hello = {f"{self.HELLO}/": None, f"{self.HELLO}/desc": self.desc.encode(), f"{self.HELLO}/files": b"%FILES%\n"}
        self.assertEqual(set(c.read_repository_db(self.db(hello))), {"hello"})
        for extra in ({"world-1.0-1/files": b"%FILES%\n"}, {"world-1.0-1/": None}):
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, "has no desc: world-1.0-1"):
                c.read_repository_db(self.db(dict(hello, **extra)))

    def test_a_desc_is_utf8(self):
        text = (self.desc + "%DESC%\nCaf\u00e9 utilities\n\n").encode()
        self.assertEqual(c.read_repository_db(self.db({f"{self.HELLO}/desc": text}))["hello"]["NAME"], "hello")
        path = self.db({f"{self.HELLO}/desc": text})
        script = ("import importlib.util, locale, sys\n"
                  "if 'utf' in locale.getencoding().lower(): sys.exit(3)\n"
                  "spec = importlib.util.spec_from_file_location('candidate_set', sys.argv[1])\n"
                  "module = importlib.util.module_from_spec(spec)\n"
                  "spec.loader.exec_module(module)\n"
                  "print(sorted(module.read_repository_db(sys.argv[2])))\n")
        env = dict(os.environ, LC_ALL="C", LANG="C", PYTHONCOERCECLOCALE="0", PYTHONUTF8="0")
        result = subprocess.run([sys.executable, "-c", script, str(fixtures.ROOT / "builder/candidate_set.py"), str(path)],
                                env=env, capture_output=True, text=True)
        if result.returncode != 3:
            self.assertEqual((result.returncode, result.stdout), (0, "['hello']\n"), result.stderr)
        with self.assertRaisesRegex(ValueError, f"{self.HELLO} has a desc that is not UTF-8"):
            c.read_repository_db(self.db({f"{self.HELLO}/desc": self.desc.encode() + b"%DESC%\nCaf\xe9\n"}))

    def gpg_records(self, stdout):
        """key_fingerprints of an inert key, with gpg's colon output replaced by the bytes STDOUT."""
        run = subprocess.run

        def fake(args, **options):
            script = "import sys; sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]))"
            return run([sys.executable, "-c", script, stdout.hex()], **options)
        with mock.patch.object(c.subprocess, "run", fake):
            return c.key_fingerprints(b"inert synthetic key")

    def test_gpg_records_are_decoded_and_guarded(self):
        primary, sub = "A" * 40, "B" * 40
        records = (b"pub:u:255:22:AAAAAAAAAAAAAAAA:1700000000:::u:::scSC:::::ed25519:::0:\n"
                   + f"fpr:::::::::{primary}:\n".encode()
                   + b"uid:u::::1700000000::0000::Caf\xc3\xa9 \xe9 <developer@developer.invalid>::::::::::0:\n"
                   + b"sub:u:255:18:BBBBBBBBBBBBBBBB:1700000000::::::e:::::cv25519::\n"
                   + f"fpr:::::::::{sub}:\n".encode())
        self.assertEqual(self.gpg_records(records), (primary, {primary: "scSC", sub: "e"}))
        truncated = records.replace(f"fpr:::::::::{sub}:".encode(), b"fpr:::")
        with self.assertRaisesRegex(ValueError, "the developer public key has no fingerprint"):
            self.gpg_records(truncated)


if __name__ == "__main__":
    unittest.main()
