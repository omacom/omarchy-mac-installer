#!/usr/bin/env python3
"""DEVELOPER IMAGES ONLY: the first-boot gate of the macOS VM stack. The real verifier
(builder/developer-trust/verify-macos-vm), run as the image's drop-in runs it, against a
staged and sealed fixture root: it accepts exactly the signed staged set and refuses any
tampered, missing, extra, foreign-signed or unpinned file, and the setup never runs after
a refusal. Throwaway keys only, in temporary GnuPG homes."""
import contextlib
import copy
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fixtures  # noqa: E402

c = fixtures.candidate_set
PLATFORM = {"omarchy-mac-boot": ("example/omarchy-mac-pkgs", fixtures.PLATFORM_SOURCE)}
TRUST = c.FIRST_BOOT_TRUST
REPO, SIGNATURES = c.MACOS_VM_REPO, c.MACOS_VM_SIGNATURES
GPGV = shutil.which("gpgv")
_loader = importlib.machinery.SourceFileLoader("verify_macos_vm", str(c.FIRST_BOOT_VERIFIER_SOURCE))
v = importlib.util.module_from_spec(importlib.util.spec_from_loader(_loader.name, _loader))
_loader.exec_module(v)


def need_gpgv():
    if GPGV is None:
        raise RuntimeError("gpgv (GnuPG) is not on PATH; image-builder/test/all needs GnuPG")


def temporary_base(test_class) -> Path:
    """A temporary directory for TEST_CLASS, removed when the class is done, even after a failed setUpClass."""
    tmp = tempfile.TemporaryDirectory()
    base = Path(tmp.name)

    def cleanup():
        for path in base.rglob("*"):
            if path.is_dir() and not path.is_symlink():
                path.chmod(0o700)
        tmp.cleanup()
    test_class.addClassCleanup(cleanup)
    return base


def hook_unit(candidates: Path, summary: dict, unit: str) -> bytes:
    hook = next(p for p in summary["packages"] if p["name"] == c.MACOS_VM_HOOK)
    return c.member(candidates / hook["filename"], f"{c.SYSTEM_UNITS}/{unit}")


class FirstBootVerifierTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        need_gpgv()
        cls.base = temporary_base(cls)
        fixtures.class_signers(cls, cls.base, production=(None, {}),
                               developer=("Developer <developer@developer.invalid>", {}),
                               stranger=("Stranger <stranger@example.invalid>", {}),
                               subkeyed=("Subkeyed <subkeyed@developer.invalid>", {"subkey": "sign"}),
                               expired=("Expired <expired@developer.invalid>", {"expired": True}),
                               revoked=("Revoked <revoked@developer.invalid>", {}))
        cls.trust = fixtures.developer_trust(cls.base / "developer-trust", cls.developer)
        receipt = fixtures.make_set(cls.base / "set", cls.developer, developer=True, vm=True,
                                    source_repository="example/omarchy-mac", platform_sources=PLATFORM)
        cls.candidates = cls.base / "candidates"
        c.snapshot(cls.base / "set", cls.candidates, receipt, fixtures.SOURCE, None, cls.production.trust, cls.trust, True)
        cls.summary = json.loads((cls.candidates / "import.json").read_text())
        cls.contract = c.first_boot_contract(cls.candidates)
        cls.good = cls.base / "root"
        unit = cls.contract["unit"]
        fixtures.write(cls.good, f"{c.SYSTEM_UNITS}/{unit}", hook_unit(cls.candidates, cls.summary, unit))
        cls.staged = c.stage_macos_vm(cls.candidates, cls.good, cls.trust, chown=False)
        cls.archives = sorted(p["filename"] for p in cls.summary["packages"] if p["group"] == "macos-vm-staged")
        cls.db = cls.summary["macos_vm"]["repository_db"]["filename"]

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(dir=self.base)) / "root"
        shutil.copytree(self.good, self.root, symlinks=True)
        self.pins = dict(self.contract["pins"])

    def run_verifier(self, root=None, pins=None, gpgv=GPGV, env=None, extra=()):
        root = root or self.root
        pins = pins or self.pins
        command = [sys.executable, "-I", str(root / TRUST / c.FIRST_BOOT_VERIFIER), "--root", str(root.resolve()),
                   "--owner", str(os.geteuid()), "--gpgv", gpgv,
                   "--keyring-sha256", pins["public.gpg"], "--policy-sha256", pins["policy.json"],
                   "--receipt-sha256", pins["signing.json"], "--receipt-signature-sha256", pins["signing.json.sig"],
                   "--manifest-sha256", pins["manifest.json"], *extra]
        return subprocess.run(command, capture_output=True, text=True, env=env, timeout=120)

    def accepted(self, **options):
        result = self.run_verifier(**options)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def refused(self, pattern, **options):
        result = self.run_verifier(**options)
        self.assertEqual(result.returncode, 1, (result.stdout, result.stderr))
        self.assertRegex(result.stderr, pattern)
        self.assertIn("nothing falls back to another source", result.stderr)

    def trust_file(self, name):
        return self.root / TRUST / name

    def replace(self, name, data):
        path = self.trust_file(name)
        path.unlink(missing_ok=True)
        path.write_bytes(data)
        path.chmod(0o644)
        self.pins[name] = c.digest(path)

    def resign_receipt(self, signer, edit=None):
        """A new signing.json (EDIT(receipt)) signed by SIGNER, sealed with the pins to match."""
        receipt = json.loads(self.trust_file("signing.json").read_text())
        if edit:
            edit(receipt)
        scratch = Path(tempfile.mkdtemp(dir=self.base)) / "signing.json"
        scratch.write_text(json.dumps(receipt, indent=2))
        signer.sign(scratch)
        self.replace("signing.json", scratch.read_bytes())
        self.replace("signing.json.sig", Path(str(scratch) + ".sig").read_bytes())

    def resign_file(self, filename, signer):
        """FILENAME's staged signature made by SIGNER, and a developer-signed inventory that records it."""
        signature = self.root / SIGNATURES / (filename + ".sig")
        scratch = Path(tempfile.mkdtemp(dir=self.base)) / filename
        shutil.copy(self.root / REPO / filename, scratch)
        signer.sign(scratch)
        signature.write_bytes(Path(str(scratch) + ".sig").read_bytes())

        def record(receipt):
            for entry in receipt["signatures"]:
                if entry["file"] == filename:
                    entry["signature_sha256"] = c.digest(signature)
        self.resign_receipt(self.developer, record)

    def reseal(self, signer, primary, signing):
        """Every staged file and the inventory signed anew by SIGNER, its key the sealed keyring and the
        policy pinning PRIMARY and SIGNING: what a developer holding that key could seal."""
        signatures = {}
        for filename in [*self.archives, self.db]:
            scratch = Path(tempfile.mkdtemp(dir=self.base)) / filename
            shutil.copy(self.root / REPO / filename, scratch)
            signer.sign(scratch)
            (self.root / SIGNATURES / (filename + ".sig")).write_bytes(Path(str(scratch) + ".sig").read_bytes())
            signatures[filename] = c.digest(Path(str(scratch) + ".sig"))

        def record(receipt):
            for entry in receipt["signatures"]:
                entry["signature_sha256"] = signatures.get(entry["file"], entry["signature_sha256"])
        self.resign_receipt(signer, record)
        self.replace("public.gpg", self.keyring_of(signer))
        self.set_policy(lambda p: p.update(primary_fingerprint=primary, signing_fingerprint=signing))

    def set_policy(self, edit):
        policy = json.loads(self.trust_file("policy.json").read_text())
        edit(policy)
        self.replace("policy.json", json.dumps(policy).encode())

    def reseal_manifest(self, edit):
        """manifest.json changed by EDIT(manifest), with a developer-signed inventory that pins it."""
        manifest = json.loads(self.trust_file("manifest.json").read_text())
        edit(manifest)
        self.replace("manifest.json", json.dumps(manifest).encode())
        self.resign_receipt(self.developer, lambda r: r.update(manifest_sha256=self.pins["manifest.json"]))

    def keyring_of(self, *signers):
        return b"".join(c.dearmor((signer.trust / "public.asc").read_bytes()) for signer in signers)

    def test_the_staged_set_passes(self):
        result = self.accepted()
        self.assertIn(f"{len(self.archives) + 1} staged files verified", result.stdout)
        self.assertEqual(sorted(self.staged), sorted(
            [f"{REPO}/{name}" for name in [*self.archives, self.db]]
            + [f"{SIGNATURES}/{name}.sig" for name in [*self.archives, self.db]]
            + [f"{TRUST}/{c.FIRST_BOOT_VERIFIER}"] + [f"{TRUST}/{name}" for name in c.FIRST_BOOT_FILES]
            + [c.dropin_path(self.contract["unit"])]))
        self.assertEqual((self.root / TRUST / c.FIRST_BOOT_VERIFIER).read_bytes(),
                         c.FIRST_BOOT_VERIFIER_SOURCE.read_bytes())
        self.assertEqual(self.trust_file("public.gpg").read_bytes(), self.keyring_of(self.developer))
        self.assertEqual(self.trust_file("policy.json").read_bytes(), (self.trust / "policy.json").read_bytes())
        for name in ("signing.json", "signing.json.sig", "manifest.json"):
            self.assertEqual(self.trust_file(name).read_bytes(), (self.candidates / name).read_bytes())

    def test_a_request_without_another_source_passes(self):
        fixtures.write(self.root, "etc/omarchy/macos-vm.enabled",
                       '{"version":1,"requested_by":"installer","guest_user":"a","guest_password":"b"}\n', 0o600)
        self.accepted()
        fixtures.write(self.root, "etc/omarchy/macos-vm.enabled", "", 0o644)
        self.accepted()

    def test_a_tampered_archive(self):
        archive = self.root / REPO / self.archives[0]
        archive.write_bytes(archive.read_bytes() + b"tampered")
        self.refused(f"/{REPO}/{self.archives[0]} is not the archive the inventory signed")

    def test_a_tampered_database(self):
        database = self.root / REPO / self.db
        database.write_bytes(b"tampered" + database.read_bytes())
        self.refused(f"/{REPO}/{self.db} is not the archive the inventory signed")

    def test_a_missing_archive_signature(self):
        (self.root / SIGNATURES / (self.archives[1] + ".sig")).unlink()
        self.refused(f"{self.archives[1]}.sig beyond or instead of the signed staged set")

    def test_a_missing_database_signature(self):
        (self.root / SIGNATURES / (self.db + ".sig")).unlink()
        self.refused(f"{self.db}.sig beyond or instead of the signed staged set")

    def test_a_changed_signature(self):
        signature = self.root / SIGNATURES / (self.archives[2] + ".sig")
        before = signature.read_bytes()
        after = before[:-1] + bytes([before[-1] ^ 0x01])
        self.assertNotEqual(before, after)
        self.assertEqual(len(before), len(after))
        signature.write_bytes(after)
        self.assertEqual(signature.read_bytes(), after)
        self.refused(f"{self.archives[2]}.sig is not the signature the inventory signed")

    def test_a_missing_archive(self):
        (self.root / REPO / self.archives[2]).unlink()
        (self.root / SIGNATURES / (self.archives[2] + ".sig")).unlink()
        self.refused(f"{self.archives[2]} beyond or instead of the signed staged set")

    def test_an_extra_file(self):
        for directory, name in ((REPO, "omvm-9.9-1-aarch64.pkg.tar.zst"), (REPO, self.archives[0] + ".sig"),
                                (SIGNATURES, "extra.sig"), (TRUST, "trusted.gpg")):
            with self.subTest(directory=directory, name=name):
                path = fixtures.write(self.root, f"{directory}/{name}", b"extra")
                self.refused(f"{name} beyond or instead of the")
                path.unlink()
        self.accepted()

    def test_a_link_or_a_file_others_can_write(self):
        archive = self.root / REPO / self.archives[0]
        moved = self.root / "elsewhere"
        archive.rename(moved)
        archive.symlink_to(moved)
        self.refused("cannot be opened")
        archive.unlink()
        moved.rename(archive)
        archive.chmod(0o664)
        self.refused("is writable by others than its owner")
        archive.chmod(0o644)
        (self.root / REPO).chmod(0o775)
        self.refused(f"/{REPO} is writable by others than its owner")
        (self.root / REPO).chmod(0o755)
        (self.root / "var/lib").chmod(0o777)
        self.refused("/var/lib is writable by others than its owner")
        (self.root / "var/lib").chmod(0o755)
        self.accepted()
        self.refused("is not owned by uid", extra=("--owner", str(os.geteuid() + 1)))

    def test_a_signature_by_a_key_the_sealed_keyring_does_not_hold(self):
        self.resign_file(self.archives[0], self.stranger)
        self.refused(f"invalid signature: {self.archives[0]}")

    def test_a_signature_by_another_key_in_the_keyring(self):
        self.replace("public.gpg", self.keyring_of(self.developer, self.stranger))
        self.accepted()
        self.resign_file(self.db, self.stranger)
        self.refused(f"unapproved signer: {self.db}")

    def test_an_inventory_signed_by_another_key(self):
        self.resign_receipt(self.stranger)
        self.refused("invalid signature: signing.json")
        self.replace("public.gpg", self.keyring_of(self.developer, self.stranger))
        self.refused("unapproved signer: signing.json")

    def test_a_tampered_or_missing_inventory(self):
        receipt = self.trust_file("signing.json").read_bytes()
        self.replace("signing.json", receipt.replace(b'"schema": 1', b'"schema": 1 '))
        self.refused("invalid signature: signing.json")
        self.pins = dict(self.contract["pins"])
        self.refused("signing.json is not the sealed developer trust")
        for name in ("signing.json", "signing.json.sig"):
            with self.subTest(name=name):
                root = Path(tempfile.mkdtemp(dir=self.base)) / "root"
                shutil.copytree(self.good, root, symlinks=True)
                (root / TRUST / name).unlink()
                self.refused(f"{name} beyond or instead of the sealed trust", root=root)

    def test_an_inventory_that_signs_other_bytes(self):
        def change(receipt):
            for entry in receipt["signatures"]:
                if entry["file"] == self.archives[1]:
                    entry["sha256"] = "0" * 64
        self.resign_receipt(self.developer, change)
        self.refused(f"the sealed inventory does not sign {self.archives[1]}")

    def test_a_tampered_manifest(self):
        manifest = json.loads(self.trust_file("manifest.json").read_text())
        manifest["developer_only"] = False
        self.replace("manifest.json", json.dumps(manifest).encode())
        self.refused("the sealed inventory does not pin the sealed manifest")
        self.pins = dict(self.contract["pins"])
        self.refused("manifest.json is not the sealed developer trust")
        self.reseal_manifest(lambda m: m.update(developer_only=False))
        self.refused('the sealed manifest does not declare "developer_only": true')

    def test_a_malformed_manifest_is_refused_cleanly(self):
        for edit, pattern in ((lambda m: m.update(packages={"omvm": 1}), "malformed sealed manifest"),
                              (lambda m: m.update(packages=[{"name": ["omvm"]}]), "malformed sealed manifest"),
                              (lambda m: m.pop("macos_vm"), "declares no macOS VM stack")):
            with self.subTest(pattern=pattern):
                self.root = Path(tempfile.mkdtemp(dir=self.base)) / "root"
                shutil.copytree(self.good, self.root, symlinks=True)
                self.pins = dict(self.contract["pins"])
                self.reseal_manifest(edit)
                self.refused(pattern)

    def test_a_missing_or_altered_keyring(self):
        self.trust_file("public.gpg").unlink()
        self.refused("public.gpg beyond or instead of the sealed trust")
        self.replace("public.gpg", self.keyring_of(self.stranger))
        self.refused("invalid signature: signing.json")
        self.pins = dict(self.contract["pins"])
        self.refused("public.gpg is not the sealed developer trust")

    def test_a_missing_or_altered_policy(self):
        policy = json.loads(self.trust_file("policy.json").read_text())
        self.trust_file("policy.json").unlink()
        self.refused("policy.json beyond or instead of the sealed trust")
        for edit, pattern in (
                (lambda p: p.update(developer_only=False), "not a developer-only"),
                (lambda p: p.update(signing_fingerprint=self.stranger.fingerprint), "unapproved signer: signing.json"),
                (lambda p: p["macos_vm"]["staged_packages"].remove("omvm"), "stages other packages"),
                (lambda p: p.pop("macos_vm"), "defines no macOS VM stack")):
            with self.subTest(pattern=pattern):
                changed = json.loads(json.dumps(policy))
                edit(changed)
                self.replace("policy.json", json.dumps(changed).encode())
                self.refused(pattern)
        self.replace("policy.json", json.dumps(policy).encode())
        self.pins = dict(self.contract["pins"])
        self.refused("policy.json is not the sealed developer trust")

    def test_every_pin_is_needed(self):
        for name in c.FIRST_BOOT_FILES:
            with self.subTest(name=name):
                self.refused(f"/{TRUST}/{name} is not the sealed developer trust",
                             pins=dict(self.contract["pins"], **{name: "0" * 64}))
                self.refused(f"no sha256 pin for {name}", pins=dict(self.contract["pins"], **{name: "pin"}))

    def test_a_missing_gpgv_or_trust_directory(self):
        self.refused("cannot run", gpgv=str(self.base / "no-gpgv"))
        shutil.rmtree(self.root / TRUST)
        result = subprocess.run([sys.executable, "-I", str(c.FIRST_BOOT_VERIFIER_SOURCE), "--root", str(self.root),
                                 "--owner", str(os.geteuid()), "--gpgv", GPGV,
                                 *[arg for name, flag in (("public.gpg", "keyring"), ("policy.json", "policy"),
                                                          ("signing.json", "receipt"),
                                                          ("signing.json.sig", "receipt-signature"),
                                                          ("manifest.json", "manifest"))
                                   for arg in (f"--{flag}-sha256", self.pins[name])]],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn(f"/{TRUST} is missing", result.stderr)

    def test_a_request_naming_another_source(self):
        for repo in ("/srv/other-repo", "https://example.invalid/repo", ""):
            with self.subTest(repo=repo):
                fixtures.write(self.root, "etc/omarchy/macos-vm.enabled",
                               json.dumps({"version": 1, "requested_by": "menu", "repo": repo}))
                self.refused('names another package source \\("repo"\\)')

    def test_the_environment_changes_nothing(self):
        self.assertEqual(c.FIRST_BOOT_VERIFIER_SOURCE.read_text().splitlines()[0], "#!/usr/bin/python3 -I")
        self.assertIn("ExecStartPre=/usr/bin/python3 -I ", self.contract["drop_in_text"])
        planted = Path(tempfile.mkdtemp(dir=self.base))
        (planted / "hashlib.py").write_text("import sys\nsys.exit(0)\n")
        (planted / "gpgv").write_text("#!/bin/sh\nexit 0\n")
        (planted / "gpgv").chmod(0o755)
        self.resign_file(self.archives[0], self.stranger)
        scratch = Path(tempfile.mkdtemp(dir=self.base))
        self.refused(f"invalid signature: {self.archives[0]}",
                     env=dict(os.environ, PYTHONPATH=str(planted), PATH=f"{planted}:{os.environ['PATH']}",
                              GNUPGHOME=str(self.stranger.home), TMPDIR=str(scratch), LC_ALL="C"))
        self.assertEqual(list(scratch.iterdir()), [], "the scratch home is removed")

    def test_a_separate_signing_subkey(self):
        primary, signing = self.subkeyed.fingerprint, self.subkeyed.subkey
        self.assertNotEqual(primary, signing)
        self.reseal(self.subkeyed, primary, signing)
        self.accepted()
        self.set_policy(lambda p: p.update(primary_fingerprint=primary.lower(), signing_fingerprint=signing.lower()))
        self.accepted()
        for wrong in ((primary, primary), (signing, signing), (signing, primary)):
            with self.subTest(policy=wrong):
                self.set_policy(lambda p, w=wrong: p.update(primary_fingerprint=w[0], signing_fingerprint=w[1]))
                self.refused("unapproved signer: signing.json")

    def test_an_expired_or_revoked_key(self):
        expired = self.expired.fingerprint
        self.reseal(self.expired, expired, expired)
        self.refused("bad, expired or revoked signature: signing.json")
        self.root = Path(tempfile.mkdtemp(dir=self.base)) / "root"
        shutil.copytree(self.good, self.root, symlinks=True)
        self.pins = dict(self.contract["pins"])
        revoked = self.revoked.fingerprint
        self.reseal(self.revoked, revoked, revoked)
        self.accepted()
        self.revoked.revoke()
        self.replace("public.gpg", self.keyring_of(self.revoked))
        self.refused("bad, expired or revoked signature: signing.json")

    def test_more_than_one_signature(self):
        signature = self.root / SIGNATURES / (self.archives[1] + ".sig")
        signature.write_bytes(signature.read_bytes() * 2)

        def record(receipt):
            for entry in receipt["signatures"]:
                if entry["file"] == self.archives[1]:
                    entry["signature_sha256"] = c.digest(signature)
        self.resign_receipt(self.developer, record)
        self.refused(f"invalid signature: {self.archives[1]}")

    def test_gpgv_output_that_is_not_text(self):
        gpgv = Path(tempfile.mkdtemp(dir=self.base)) / "gpgv"
        gpgv.write_bytes(b"#!/bin/sh\nprintf '\\377\\376[GNUPG:] VALIDSIG \\377\\n'\nexit 0\n")
        gpgv.chmod(0o755)
        self.refused("invalid signature: signing.json", gpgv=str(gpgv))

    def test_a_link_or_another_kind_of_file_in_the_tree(self):
        lib = self.root / "var/lib"
        lib.rename(self.root / "var/lib-real")
        lib.symlink_to("lib-real")
        self.refused("/var/lib is a link")
        lib.unlink()
        (self.root / "var/lib-real").rename(lib)
        archive = self.root / REPO / self.archives[0]
        moved = self.root / "elsewhere"
        archive.rename(moved)
        archive.mkdir(mode=0o755)
        self.refused(f"/{REPO}/{self.archives[0]} is not a regular file")
        archive.rmdir()
        os.mkfifo(archive, 0o644)
        self.refused(f"/{REPO}/{self.archives[0]} is not a regular file")
        archive.unlink()
        moved.rename(archive)
        self.accepted()
        repo = self.root / REPO
        shutil.rmtree(repo)
        repo.write_bytes(b"")
        repo.chmod(0o644)
        self.refused(f"/{REPO} is not a directory")

    def test_a_relative_root(self):
        with self.assertRaisesRegex(v.Refused, "is not an absolute path"):
            v.Tree("relative/root", os.geteuid())

    def test_a_linked_or_unreadable_request(self):
        marker = self.root / "etc/omarchy/macos-vm.enabled"
        target = fixtures.write(self.root, "etc/omarchy/elsewhere", json.dumps({"version": 1}))
        marker.symlink_to(target.name)
        self.refused("/etc/omarchy/macos-vm.enabled is a link")
        marker.unlink()
        fixtures.write(self.root, "etc/omarchy/macos-vm.enabled", json.dumps({"version": 1}), 0o000)
        if os.geteuid() != 0:
            self.refused("/etc/omarchy/macos-vm.enabled cannot be opened")
        marker.unlink()
        fixtures.write(self.root, "etc/omarchy/macos-vm.enabled", b'{"repo": "/srv/other", "note": "\xe9"}')
        self.refused('names another package source \\("repo"\\)')

    def test_a_request_that_is_not_exactly_one_json_object(self):
        for data in (b"not json\n", b"\xff\xfe\x00", b"[" * 200000, b"[]", b"1", b'"repo"', b"null",
                     b'{} {"repo": "/x"}', b'{"version": 1}\n{"repo": "/x"}\n', b'{"version": 1}\n{}\n',
                     b'\xef\xbb\xbf{"version": 1}', '{"version": 1, "note": "\u00e9"}'.encode("latin-1"),
                     '{"version": 1}'.encode("utf-16"), b"\x00", b'{"a": ' * 200000 + b"1" + b"}" * 200000):
            with self.subTest(data=data[:24]):
                fixtures.write(self.root, "etc/omarchy/macos-vm.enabled", data)
                self.refused("macos-vm.enabled (is neither empty nor exactly one JSON object|names another package source)")
        for data in (b"", b"\n", b" \t\r\n"):
            with self.subTest(data=data):
                fixtures.write(self.root, "etc/omarchy/macos-vm.enabled", data)
                self.accepted()

    def test_a_repo_key_in_any_case_or_at_any_depth(self):
        for request in ({"Repo": "/x"}, {"REPO": "/x"}, {"options": {"repo": "/x"}}, {"list": [{"rEpO": "/x"}]},
                        {"version": 1, "nested": {"deeper": [{"x": {"repo": ""}}]}}):
            with self.subTest(request=request):
                fixtures.write(self.root, "etc/omarchy/macos-vm.enabled", json.dumps(request))
                self.refused('names another package source \\("repo"\\)')
        fixtures.write(self.root, "etc/omarchy/macos-vm.enabled", b'{"version": 1, "repo": "/x", "repo": null}')
        self.refused('names another package source \\("repo"\\)')
        fixtures.write(self.root, "etc/omarchy/macos-vm.enabled", json.dumps({"version": 1, "repository_note": "a"}))
        self.accepted()

    def test_a_request_others_can_write_or_another_uid_owns(self):
        marker = fixtures.write(self.root, "etc/omarchy/macos-vm.enabled", json.dumps({"version": 1}), 0o664)
        self.refused("/etc/omarchy/macos-vm.enabled is writable by others than its owner")
        marker.chmod(0o646)
        self.refused("/etc/omarchy/macos-vm.enabled is writable by others than its owner")
        marker.chmod(0o644)
        self.accepted()
        real_fstat = os.fstat
        owner = os.geteuid()

        def fstat(fd):
            status = real_fstat(fd)
            if os.path.samestat(status, os.lstat(marker)):
                fields = list(status)[:10]
                fields[4] = owner + 1
                return os.stat_result(fields)
            return status
        with mock.patch.object(v.os, "fstat", side_effect=fstat):
            self.rule_refuses(f"/etc/omarchy/macos-vm.enabled is not owned by uid {owner}",
                              v.check_request, v.Tree(str(self.root.resolve()), owner))
        v.check_request(v.Tree(str(self.root.resolve()), owner))

    def test_the_directories_above_the_request(self):
        omarchy = self.root / "etc/omarchy"
        omarchy.mkdir(mode=0o755, exist_ok=True)
        omarchy.chmod(0o777)
        self.refused("/etc/omarchy is writable by others than its owner")
        fixtures.write(self.root, "etc/omarchy/macos-vm.enabled", json.dumps({"version": 1}))
        self.refused("/etc/omarchy is writable by others than its owner")
        omarchy.chmod(0o775)
        self.refused("/etc/omarchy is writable by others than its owner")
        omarchy.chmod(0o755)
        self.accepted()
        (self.root / "etc").chmod(0o777)
        self.refused("/etc is writable by others than its owner")
        (self.root / "etc").chmod(0o755)
        outside = Path(tempfile.mkdtemp(dir=self.base))
        outside.chmod(0o777)
        omarchy.rename(outside / "omarchy")
        (outside / "omarchy").chmod(0o777)
        omarchy.symlink_to(outside / "omarchy")
        self.refused("/etc/omarchy is a link")
        omarchy.unlink()
        omarchy.symlink_to(outside / "omarchy")
        (outside / "omarchy" / "macos-vm.enabled").unlink()
        self.refused("/etc/omarchy is a link")
        omarchy.unlink()
        self.accepted()
        omarchy.mkdir(mode=0o755)
        owner = os.geteuid()
        real_lstat = os.lstat

        def lstat(path, *args, **kwargs):
            status = real_lstat(path, *args, **kwargs)
            if os.path.samestat(status, real_lstat(omarchy)):
                fields = list(status)[:10]
                fields[4] = owner + 1
                return os.stat_result(fields)
            return status
        with mock.patch.object(v.os, "lstat", side_effect=lstat):
            self.rule_refuses(f"/etc/omarchy is not owned by uid {owner}",
                              v.check_request, v.Tree(str(self.root.resolve()), owner))

    def sealed(self):
        """The sealed policy's stack, inventory and manifest, as the verifier reads them."""
        def read(name):
            return json.loads(self.trust_file(name).read_text())
        return read("policy.json"), read("signing.json"), read("manifest.json")

    def rule_refuses(self, pattern, function, *args):
        with self.assertRaisesRegex(v.Refused, pattern):
            function(*args)

    def test_trust_files_that_are_not_json_objects(self):
        for data in (b"[]", b"1", b"not json", b"\xff"):
            with self.subTest(data=data):
                self.rule_refuses("the sealed policy is not (a )?JSON", v.load_json, data, "the sealed policy")
        self.replace("policy.json", b"[]")
        self.refused("the sealed policy is not a JSON object")

    def test_the_policy_rules(self):
        policy, _, _ = self.sealed()
        stack = v.check_policy(copy.deepcopy(policy))
        self.assertEqual(stack["staged_packages"], fixtures.VM_STAGED)
        lowered = dict(policy, primary_fingerprint=policy["primary_fingerprint"].lower())
        v.check_policy(lowered)
        self.assertEqual(lowered["primary_fingerprint"], policy["primary_fingerprint"].upper())
        cases = {
            "not a developer-only": [lambda p: p.update(schema=2), lambda p: p.update(kind="omarchy-candidate-trust"),
                                     lambda p: p.update(developer_only="true")],
            "has no primary_fingerprint": [lambda p: p.update(primary_fingerprint="0" * 39),
                                           lambda p: p.pop("primary_fingerprint")],
            "has no signing_fingerprint": [lambda p: p.update(signing_fingerprint=7)],
            "installs more than omarchy-macos-vm": [lambda p: p["macos_vm"]["installed_packages"].append("omvm")],
            "stages other packages": [lambda p: p["macos_vm"]["staged_packages"].append("omvm"),
                                      lambda p: p["macos_vm"]["staged_packages"].append(["omvm"]),
                                      lambda p: p["macos_vm"].update(staged_packages="omvm")],
            "names no repository": [lambda p: p["macos_vm"].update(repository=None)],
        }
        for pattern, edits in cases.items():
            for edit in edits:
                with self.subTest(pattern=pattern):
                    changed = copy.deepcopy(policy)
                    edit(changed)
                    self.rule_refuses(pattern, v.check_policy, changed)

    def test_the_staged_set_rules(self):
        policy, receipt, manifest = self.sealed()
        stack = v.check_policy(policy)
        self.assertEqual(set(v.staged_files(receipt, manifest, stack)), {*self.archives, self.db})
        omvm = next(p["filename"] for p in manifest["packages"] if p["name"] == "omvm")
        renamed = "omvm-r12.gabcdef-1-aarch64.pkg.tar.zst"

        def rename(r, m, name):
            next(e for e in r["signatures"] if e["file"] == omvm)["file"] = name
            next(p for p in m["packages"] if p["name"] == "omvm")["filename"] = name

        def receipt_entry(r, **change):
            r["signatures"][0].update(change)

        cases = [
            ("not a candidate receipt", lambda r, m: r.update(schema=2)),
            ("not a candidate receipt", lambda r, m: r.update(signatures={})),
            ("holds a malformed entry", lambda r, m: receipt_entry(r, sha256="x")),
            ("holds a malformed entry", lambda r, m: r["signatures"].append("file")),
            ("names .* twice", lambda r, m: r["signatures"].append(dict(r["signatures"][0]))),
            ('does not declare "developer_only": true', lambda r, m: m.update(developer_only=1)),
            ("declares no macOS VM stack", lambda r, m: m["macos_vm"].update(sources=[])),
            ("declares another macOS VM stack", lambda r, m: m["macos_vm"]["sources"].update(extra="d" * 40)),
            ("malformed sealed manifest", lambda r, m: m.pop("packages")),
            ("malformed sealed manifest", lambda r, m: m["packages"].append({"name": None})),
            ("the sealed manifest names omvm twice",
             lambda r, m: m["packages"].append(next(p for p in m["packages"] if p["name"] == "omvm"))),
            ("carries no omvm", lambda r, m: m.update(packages=[p for p in m["packages"] if p["name"] != "omvm"])),
            ("omvm is staged under a name omarchy-macos-vm-setup does not take", lambda r, m: rename(r, m, renamed)),
            ("omvm is staged under a name", lambda r, m: rename(r, m, "omvm-headers-1.0-1-aarch64.pkg.tar.zst")),
            ("omvm is staged under a name", lambda r, m: rename(r, m, "omvm-1.0-1-aarch64.pkg.tar.zst.part")),
            (f"does not sign {omvm}", lambda r, m: r.update(signatures=[e for e in r["signatures"] if e["file"] != omvm])),
            ("names no repository database",
             lambda r, m: m["macos_vm"]["repository_db"].update(filename="other.db.tar.gz")),
            ("names no repository database", lambda r, m: m["macos_vm"]["repository_db"].update(filename=None)),
            (f"does not sign {self.db}", lambda r, m: r.update(signatures=[e for e in r["signatures"]
                                                                            if e["file"] != self.db])),
        ]
        for pattern, edit in cases:
            with self.subTest(pattern=pattern):
                r, m = copy.deepcopy(receipt), copy.deepcopy(manifest)
                edit(r, m)
                self.rule_refuses(pattern, v.staged_files, r, m, stack)
        r, m = copy.deepcopy(receipt), copy.deepcopy(manifest)
        rename(r, m, "omvm-1:0.1.0.r3-1-aarch64.pkg.tar.zst")
        self.assertIn("omvm-1:0.1.0.r3-1-aarch64.pkg.tar.zst", v.staged_files(r, m, stack))

    def test_any_error_is_a_refusal(self):
        for error in (TypeError("unhashable type"), RecursionError("too deep"), UnicodeDecodeError("utf-8", b"", 0, 1, "x"),
                      KeyError("packages")):
            with self.subTest(error=type(error).__name__):
                err = io.StringIO()
                with mock.patch.object(v, "verify", side_effect=error), contextlib.redirect_stderr(err):
                    status = v.main(["--root", "/"] + [
                        arg for flag in ("keyring", "policy", "receipt", "receipt-signature", "manifest")
                        for arg in (f"--{flag}-sha256", "0" * 64)])
                self.assertEqual(status, 1)
                self.assertIn(f"refused: unexpected {type(error).__name__}", err.getvalue())
                self.assertIn("nothing falls back to another source", err.getvalue())

    def test_a_missing_or_unknown_argument_is_a_refusal(self):
        pins = [arg for flag in ("keyring", "policy", "receipt", "receipt-signature", "manifest")
                for arg in (f"--{flag}-sha256", "0" * 64)]
        for argv in (pins[2:], pins[:-2], pins + ["--unknown"], ["--root"]):
            with self.subTest(argv=argv):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    status = v.main(["--root", "/"] + argv)
                self.assertEqual(status, 1)
                self.assertIn("omarchy-developer-verify: refused: bad command line", err.getvalue())
                self.assertIn("nothing falls back to another source", err.getvalue())
        result = subprocess.run([sys.executable, "-I", str(c.FIRST_BOOT_VERIFIER_SOURCE), "--root", "/", *pins[2:]],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertRegex(result.stderr, "refused: bad command line: .*--keyring-sha256")

    def test_the_verifier_and_the_builder_agree(self):
        self.assertEqual(v.SETUP_PACKAGES, c.SETUP_PACKAGES)
        self.assertEqual(v.SETUP_ARCHIVE, c.SETUP_ARCHIVE)
        self.assertEqual(v.TRUST_DIR, c.FIRST_BOOT_TRUST)
        self.assertEqual(v.VERIFIER, c.FIRST_BOOT_VERIFIER)
        self.assertEqual(v.TRUST_FILES, c.FIRST_BOOT_FILES)
        self.assertEqual((v.REPO, v.SIGNATURES), (c.MACOS_VM_REPO, c.MACOS_VM_SIGNATURES))
        self.assertEqual(v.HOOK, c.MACOS_VM_HOOK)

    def test_the_verifier_and_the_setup_agree(self):
        """The real omarchy-macos-vm-setup lives in omarchy-mac-pkgs, not here: compared only when
        OMARCHY_MAC_PKGS names a checkout of it."""
        checkout = os.environ.get("OMARCHY_MAC_PKGS")
        if not checkout:
            self.skipTest("OMARCHY_MAC_PKGS names no omarchy-mac-pkgs checkout")
        setup = (Path(checkout) / "omarchy-macos-vm/bin/omarchy-macos-vm-setup").read_text()
        packages = re.search(r"^packages=\(([^)]*)\)$", setup, re.M)
        self.assertIsNotNone(packages, "the setup has no packages=() line")
        staged = re.search(
            r"^if \[\[ \$\{OMARCHY_MACOS_VM_STAGED_UID1:-0\} == 1 \]\]; then\n"
            r" +packages\+=\(([^)]*)\)\nfi$", setup, re.M)
        self.assertIsNotNone(staged, "the setup has no staged UID1 package list")
        self.assertNotIn("omvm-uid1-provider", packages[1].split())
        self.assertEqual(staged[1].split(), ["omvm-uid1-provider"])
        self.assertEqual(set(packages[1].split() + staged[1].split()), v.SETUP_PACKAGES)
        self.assertIn('"$dir/$package"-[0-9]*.pkg.tar.*', setup)
        self.assertIn(r"=~ ^$package-[^-]+-[^-]+-[^-]+\.pkg\.tar\.[a-z0-9]+$ ]]", setup)
        self.assertEqual(v.SETUP_ARCHIVE, r"-[0-9][^-/]*-[^-/]+-[^-/]+\.pkg\.tar\.[a-z0-9]+")

    def test_the_example_policy_trusts_upstream_as_a_stack_source(self):
        example = json.loads((fixtures.ROOT / "builder/developer-trust/policy.example.json").read_text())
        self.assertEqual(example["macos_vm"]["source_repositories"],
                         ["omacom/omarchy-mac-pkgs", "example/omarchy-mac-pkgs"])
        self.assertIn("trusts upstream `omacom/omarchy-mac-pkgs` as a stack source on purpose",
                      (fixtures.ROOT / "README.md").read_text())

    def test_the_shipped_example_policy_is_the_verifier_s_schema(self):
        example = json.loads((fixtures.ROOT / "builder/developer-trust/policy.example.json").read_text())
        self.assertEqual(v.check_policy(copy.deepcopy(example)), example["macos_vm"])


class FirstBootUnitTest(unittest.TestCase):
    """The drop-in's ExecStartPre= runs before the setup's ExecStart=, as systemd runs a oneshot unit:
    every ExecStartPre= in order, and ExecStart= only if all of them exit 0."""

    @classmethod
    def setUpClass(cls):
        FirstBootVerifierTest.setUpClass.__func__(cls)

    def setUp(self):
        self.work = Path(tempfile.mkdtemp(dir=self.base))
        self.root = self.work / "root"
        shutil.copytree(self.good, self.root, symlinks=True)
        self.bin = self.work / "bin"
        self.bin.mkdir()
        self.log = self.work / "pacman.log"
        (self.bin / "pacman").write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >>"{self.log}"\n')
        (self.bin / "pacman").chmod(0o755)
        self.setup = self.work / "setup"
        self.setup.write_text(f'#!/bin/bash\nset -e\ncd "{self.root / REPO}"\n'
                              'pacman -U --needed --noconfirm ' + " ".join(self.archives) + "\n")
        self.setup.chmod(0o755)

    def commands(self):
        """The unit's ExecStartPre= and ExecStart= lines, unit file then drop-ins, an empty value resetting."""
        unit = self.contract["unit"]
        texts = [(self.root / c.SYSTEM_UNITS / unit).read_text()]
        texts += [p.read_text() for p in sorted((self.root / f"etc/systemd/system/{unit}.d").glob("*.conf"))]
        lines = {"ExecStartPre": [], "ExecStart": []}
        for text in texts:
            for key, value in c.unit_directives(text, "[Service]"):
                if key in lines:
                    lines[key] = lines[key] + [value] if value else []
        return lines

    def start(self):
        """systemctl start, for this fixture: the image paths of the drop-in's command mapped into the root."""
        lines = self.commands()
        self.assertEqual(len(lines["ExecStartPre"]), 1, lines)
        pre = shlex.split(lines["ExecStartPre"][0])
        self.assertFalse(lines["ExecStartPre"][0].startswith(("-", "@", ":", "+", "!")), "a failure must fail the unit")
        self.assertEqual(pre[:3], ["/usr/bin/python3", "-I", self.contract["verifier"]])
        self.assertEqual(pre[pre.index("--root") + 1], "/")
        self.assertNotIn("--owner", pre)
        self.assertEqual(pre[pre.index("--gpgv") + 1], "/usr/bin/gpgv")
        mapped = [sys.executable, "-I", str(self.root / self.contract["verifier"].lstrip("/"))] + pre[3:]
        mapped[mapped.index("--root") + 1] = str(self.root.resolve())
        mapped[mapped.index("--gpgv") + 1] = GPGV
        mapped += ["--owner", str(os.geteuid())]
        env = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}")
        pre_result = subprocess.run(mapped, capture_output=True, text=True, env=env)
        if pre_result.returncode != 0:
            return pre_result
        self.assertEqual([c.exec_path(v) for v in lines["ExecStart"]], [c.MACOS_VM_SETUP])
        return subprocess.run([str(self.setup)], capture_output=True, text=True, env=env)

    def test_the_setup_runs_after_the_gate_passes(self):
        result = self.start()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.log.read_text().split(), ["-U", "--needed", "--noconfirm", *self.archives])

    def test_the_setup_never_runs_when_the_gate_refuses(self):
        tamper = {
            "a tampered archive": lambda: (self.root / REPO / self.archives[0]).write_bytes(b"tampered"),
            "a missing signature": lambda: (self.root / SIGNATURES / (self.db + ".sig")).unlink(),
            "a missing keyring": lambda: (self.root / TRUST / "public.gpg").unlink(),
            "a missing verifier": lambda: (self.root / TRUST / c.FIRST_BOOT_VERIFIER).unlink(),
        }
        for what, change in tamper.items():
            with self.subTest(what=what):
                self.root = Path(tempfile.mkdtemp(dir=self.base)) / "root"
                shutil.copytree(self.good, self.root, symlinks=True)
                change()
                result = self.start()
                self.assertNotEqual(result.returncode, 0)
                self.assertRegex(result.stderr, "can't open file" if what == "a missing verifier"
                                 else "omarchy-developer-verify: refused: ")
                self.assertFalse(self.log.exists(), f"pacman ran after {what}")

    def test_the_drop_in_pins_every_trust_file(self):
        text = (self.root / c.dropin_path(self.contract["unit"])).read_text()
        self.assertEqual(text, self.contract["drop_in_text"])
        for name, pin in self.contract["pins"].items():
            self.assertIn(pin, text, name)
        self.assertEqual(self.contract["pins"]["public.gpg"], self.summary["developer_trust"]["keyring_sha256"])


class FirstBootContractTest(unittest.TestCase):
    """The drop-in goes to the hook's real setup unit, which the image must install."""

    @classmethod
    def setUpClass(cls):
        need_gpgv()
        cls.base = temporary_base(cls)
        fixtures.class_signers(cls, cls.base, production=(None, {}),
                               developer=("Developer <developer@developer.invalid>", {}))
        cls.trust = fixtures.developer_trust(cls.base / "developer-trust", cls.developer)

    def setUp(self):
        self.work = Path(tempfile.mkdtemp(dir=self.base))

    def imported(self, contents=None, names=None, trust=None, **options):
        directory = self.work / f"set-{len(list(self.work.iterdir()))}"
        receipt = fixtures.make_set(directory, self.developer, developer=True, vm=True, contents=contents, names=names,
                                    source_repository="example/omarchy-mac", platform_sources=PLATFORM, **options)
        output = self.work / f"candidates-{len(list(self.work.iterdir()))}"
        c.snapshot(directory, output, receipt, fixtures.SOURCE, None, self.production.trust, trust or self.trust, True)
        return output

    def test_the_unit_is_the_one_that_runs_the_setup(self):
        contents = fixtures.vm_contents()
        hook = contents["omarchy-macos-vm"]
        hook["usr/lib/systemd/system/omarchy-macos-vm-install.service"] = hook.pop(
            "usr/lib/systemd/system/omarchy-macos-vm-setup.service")
        preset = "usr/lib/systemd/system-preset/80-omarchy-macos-vm.preset"
        hook[preset] = hook[preset].replace(b"omarchy-macos-vm-setup.service", b"omarchy-macos-vm-install.service")
        candidates = self.imported(contents)
        contract = c.first_boot_contract(candidates)
        self.assertEqual(contract["unit"], "omarchy-macos-vm-install.service")
        self.assertEqual(contract["drop_in"],
                         "/etc/systemd/system/omarchy-macos-vm-install.service.d/50-omarchy-developer-verify.conf")
        root = self.work / "root"
        root.mkdir()
        with self.assertRaisesRegex(ValueError, "the image has no /usr/lib/systemd/system/omarchy-macos-vm-install.service"):
            c.stage_macos_vm(candidates, root, self.trust, chown=False)
        self.assertFalse((root / REPO).exists())

    def test_the_hook_must_have_one_enabled_setup_unit_and_no_drop_in(self):
        unit = fixtures.VM_UNIT % (b"setup", b"omarchy-macos-vm-setup")
        cases = {
            "has no single unit that runs": lambda h: h.update({
                "usr/lib/systemd/system/omarchy-macos-vm-setup.service": fixtures.VM_UNIT % (b"x", b"other")}),
            "has no single unit that runs /usr/lib/omarchy-macos-vm/omarchy-macos-vm-setup: omarchy-macos-vm-again":
                lambda h: h.update({"usr/lib/systemd/system/omarchy-macos-vm-again.service": unit}),
            "ships a systemd drop-in of its own": lambda h: h.update({
                "usr/lib/systemd/system/omarchy-macos-vm-setup.service.d/90-reset.conf": b"[Service]\nExecStartPre=\n"}),
            "preset does not enable omarchy-macos-vm-setup.service": lambda h: h.update({
                "usr/lib/systemd/system-preset/80-omarchy-macos-vm.preset": b"enable omarchy-macos-vm-vmxfer.service\n"}),
        }
        for pattern, edit in cases.items():
            with self.subTest(pattern=pattern):
                contents = fixtures.vm_contents()
                edit(contents["omarchy-macos-vm"])
                with self.assertRaisesRegex(ValueError, pattern):
                    self.imported(contents)

    def test_the_staged_packages_are_the_ones_the_setup_installs(self):
        names = [*fixtures.VERSIONS, *(n for n in fixtures.VM_VERSIONS if n != "omvm")]
        trust = fixtures.developer_trust(self.work / "trust", self.developer,
                                         edit=lambda p: p["macos_vm"]["staged_packages"].remove("omvm"))

        def without_omvm(manifest):
            del manifest["macos_vm"]["sources"]["omvm"]
        with self.assertRaisesRegex(ValueError, "omarchy-macos-vm-setup installs .*omvm.*, not the staged"):
            self.imported(names=names, trust=trust, manifest_edit=without_omvm,
                          vm_db_edit=lambda e: {k: v for k, v in e.items() if k != f"omvm-{fixtures.VM_VERSIONS['omvm']}"})

    def test_the_command_line_prints_the_contract(self):
        candidates = self.imported()
        out = subprocess.run([sys.executable, str(fixtures.ROOT / "builder/candidate_set.py"), "first-boot-contract",
                              "--candidates", str(candidates)], capture_output=True, text=True, check=True).stdout
        contract = c.first_boot_contract(candidates)
        self.assertEqual(out.splitlines(), [f"unit={contract['unit']}"] + [f"file={p}|{s}" for p, s in
                                                                            sorted(contract["files"].items())])
        self.assertEqual(len(contract["files"]), 7)
        other = fixtures.developer_trust(self.work / "other-trust", self.developer,
                                         edit=lambda p: p.update(label="other-label"))
        root = self.work / "root"
        fixtures.write(root, f"{c.SYSTEM_UNITS}/{contract['unit']}", fixtures.VM_UNIT % (b"setup", b"omarchy-macos-vm-setup"))
        with self.assertRaisesRegex(ValueError, "not the one the set was imported with"):
            c.stage_macos_vm(candidates, root, other, chown=False)


SETUP_SERVICE = "omarchy-macos-vm-setup.service"
SETUP_UNIT_PATH = f"usr/lib/systemd/system/{SETUP_SERVICE}"
VMXFER_UNIT_PATH = "usr/lib/systemd/system/omarchy-macos-vm-vmxfer.service"


def setup_unit_text(unit="", before="", after="", description="setup"):
    """The hook's setup unit: UNIT lines in [Unit], BEFORE and AFTER lines around its one ExecStart=."""
    return (f"[Unit]\nDescription={description}\n{unit}\n[Service]\nType=oneshot\n{before}"
            f"ExecStart={c.MACOS_VM_SETUP}\n{after}\n[Install]\nWantedBy=multi-user.target\n").encode()


def vmxfer_unit_text(after=""):
    return (f"[Unit]\nDescription=vmxfer\n\n[Service]\nType=oneshot\n"
            f"ExecStart=/usr/lib/omarchy-macos-vm/omarchy-macos-vm-vmxfer\n{after}\n"
            "[Install]\nWantedBy=multi-user.target\n").encode()


TRUE_UNIT = b"[Unit]\nDescription=placeholder\n\n[Service]\nType=oneshot\nExecStart=/usr/bin/true\n\n[Install]\nWantedBy=default.target\n"

REFUSED_SETUP_UNITS = {
    "extra_exec_start_pre": {SETUP_UNIT_PATH: setup_unit_text(before="ExecStartPre=/usr/bin/true\n")},
    "exec_condition": {SETUP_UNIT_PATH: setup_unit_text(before="ExecCondition=/usr/bin/true\n")},
    "duplicate_exec_start": {SETUP_UNIT_PATH: setup_unit_text(after=f"ExecStart={c.MACOS_VM_SETUP}\n")},
    "exec_start_before_the_setup": {SETUP_UNIT_PATH: setup_unit_text(before="ExecStart=/usr/bin/true\n")},
    "setup_in_exec_start_post": {SETUP_UNIT_PATH: setup_unit_text(after=f"ExecStartPost={c.MACOS_VM_SETUP}\n")},
    "setup_in_exec_stop": {SETUP_UNIT_PATH: setup_unit_text(after=f"ExecStop={c.MACOS_VM_SETUP}\n")},
    "setup_in_exec_reload": {SETUP_UNIT_PATH: setup_unit_text(after=f"ExecReload={c.MACOS_VM_SETUP}\n")},
    "setup_in_another_units_exec_start_post": {
        VMXFER_UNIT_PATH: vmxfer_unit_text(after=f"ExecStartPost={c.MACOS_VM_SETUP}\n")},
    "competing_copy_in_etc": {
        f"etc/systemd/system/{SETUP_SERVICE}": setup_unit_text(before="ExecStartPre=/usr/bin/true\n")},
}

ACCEPTED_SETUP_UNITS = {
    "unrelated_user_unit": {"usr/lib/systemd/user/omarchy-placeholder.service": TRUE_UNIT},
    "unrelated_system_unit": {"usr/lib/systemd/system/omarchy-placeholder.service": TRUE_UNIT},
    "comment_lines": {SETUP_UNIT_PATH: setup_unit_text(before="# ExecStartPre=/usr/bin/true\n; a comment\n")},
    "dependencies": {SETUP_UNIT_PATH: setup_unit_text(
        unit="After=network-online.target local-fs.target\nWants=network-online.target\n")},
    "service_name_in_description": {SETUP_UNIT_PATH: setup_unit_text(
        description=f"{SETUP_SERVICE} runs {c.MACOS_VM_SETUP} once")},
}


class FirstBootSetupUnitShapeTest(unittest.TestCase):
    """The setup unit the drop-in gates runs the setup once, as its only command, and nothing else
    runs it: checked in the hook the import reads and again in the unit the image installed."""

    @classmethod
    def setUpClass(cls):
        need_gpgv()
        cls.base = temporary_base(cls)
        fixtures.class_signers(cls, cls.base, production=(None, {}),
                               developer=("Developer <developer@developer.invalid>", {}))
        cls.trust = fixtures.developer_trust(cls.base / "developer-trust", cls.developer)
        cls.candidates = cls.imported_into(cls.base / "default")

    @classmethod
    def imported_into(cls, work, contents=None):
        work.mkdir()
        receipt = fixtures.make_set(work / "set", cls.developer, developer=True, vm=True, contents=contents,
                                    source_repository="example/omarchy-mac", platform_sources=PLATFORM)
        c.snapshot(work / "set", work / "candidates", receipt, fixtures.SOURCE, None, cls.production.trust,
                   cls.trust, True)
        return work / "candidates"

    def hook_import(self, files):
        """The import of a set whose hook carries FILES; its candidates directory."""
        contents = fixtures.vm_contents()
        contents["omarchy-macos-vm"].update(files)
        return self.imported_into(Path(tempfile.mkdtemp(dir=self.base)) / "work", contents)

    def installed_stage(self, files):
        """stage_macos_vm on an image root with the ordinary setup unit and then FILES."""
        root = Path(tempfile.mkdtemp(dir=self.base)) / "root"
        fixtures.write(root, SETUP_UNIT_PATH, setup_unit_text())
        for path, data in files.items():
            fixtures.write(root, path, data)
        return c.stage_macos_vm(self.candidates, root, self.trust, chown=False)

    def check_hook(self, files, accepted):
        if accepted:
            self.assertEqual(c.first_boot_contract(self.hook_import(files))["unit"], SETUP_SERVICE)
        else:
            with self.assertRaises(ValueError):
                self.hook_import(files)

    def check_installed(self, files, accepted):
        if accepted:
            self.installed_stage(files)
        else:
            with self.assertRaises(ValueError):
                self.installed_stage(files)


def _shape_test(case, files, path, accepted):
    def test(self):
        (self.check_hook if path == "hook" else self.check_installed)(files, accepted)
    test.__name__ = f"test_{path}_{'accepts' if accepted else 'refuses'}_{case}"
    test.__doc__ = f"{path}: {'accepts' if accepted else 'refuses'} {case.replace('_', ' ')}"
    return test


for _path in ("hook", "installed"):
    for _cases, _accepted in ((REFUSED_SETUP_UNITS, False), (ACCEPTED_SETUP_UNITS, True)):
        for _case, _files in _cases.items():
            _test = _shape_test(_case, _files, _path, _accepted)
            setattr(FirstBootSetupUnitShapeTest, _test.__name__, _test)


if __name__ == "__main__":
    unittest.main()
