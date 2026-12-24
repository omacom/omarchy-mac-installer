import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest


MODULE_PATH = Path(__file__).resolve().parents[1] / "rebuild-python-overlay.py"
SPEC = importlib.util.spec_from_file_location("rebuild_python_overlay", MODULE_PATH)
REBUILD = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(REBUILD)

GIT_ENV = {
    **os.environ,
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": "test",
    "GIT_AUTHOR_EMAIL": "test@example.com",
    "GIT_COMMITTER_NAME": "test",
    "GIT_COMMITTER_EMAIL": "test@example.com",
}

MAIN_BASE = b'import os\n\nDEVICES = {\n    "j433ap": Device("14.8.3", True),\n}\n'
MAIN_NEW = b'import os\n\nDEVICES = {\n    "j433ap": Device("14.8.3", False),\n}\n'
MAIN_BASE_PATCHED = MAIN_BASE.replace(b"import os\n", b"import os\nimport omarchy_runtime\n")
MAIN_NEW_PATCHED = MAIN_NEW.replace(b"import os\n", b"import os\nimport omarchy_runtime\n")
PATCH = """diff --git a/build.sh b/build.sh
--- a/build.sh
+++ b/build.sh
@@ -1 +1 @@
-echo upstream
+echo omarchy
diff --git a/src/main.py b/src/main.py
--- a/src/main.py
+++ b/src/main.py
@@ -1,3 +1,4 @@
 import os
+import omarchy_runtime

 DEVICES = {
"""


def digest(data):
    return hashlib.sha256(data).hexdigest()


def archive_with(files):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, content in files.items():
            member = tarfile.TarInfo("./" + name)
            member.size = len(content)
            archive.addfile(member, io.BytesIO(content))
    buffer.seek(0)
    return tarfile.open(fileobj=buffer, mode="r")


def record(path, base, new, patched=None):
    patched_base, patched_new = patched or (base, new)
    return {
        "path": path,
        "downstream_patched": patched is not None,
        "upstream_base_sha256": digest(base),
        "upstream_sha256": digest(new),
        "base_sha256": digest(patched_base),
        "sha256": digest(patched_new),
    }


BLUETOOTH = record("asahi_firmware/bluetooth.py", b"old\n", b"new\n")
MAIN = record("src/main.py", MAIN_BASE, MAIN_NEW, (MAIN_BASE_PATCHED, MAIN_NEW_PATCHED))


class UpstreamDeltaTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name)
        self.checkout = root / "checkout"
        self.checkout.mkdir()
        self.patch = root / "0001-omarchy-engine-runtime.patch"
        self.patch.write_text(PATCH)
        self.base_patch = root / "base-0001-omarchy-engine-runtime.patch"
        self.base_patch.write_text(PATCH)
        self.git("init", "-q")
        self.write("asahi_firmware/bluetooth.py", b"old\n")
        self.write("src/main.py", MAIN_BASE)
        self.write("src/util.py", b"base\n")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "base")
        self.base_commit = self.git("rev-parse", "HEAD")
        self.write("asahi_firmware/bluetooth.py", b"new\n")

    def git(self, *arguments):
        return subprocess.run(
            ["git", "-C", str(self.checkout), *arguments],
            check=True, text=True, stdout=subprocess.PIPE, env=GIT_ENV,
        ).stdout.strip()

    def write(self, path, content):
        target = self.checkout / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)

    def commit(self):
        self.git("add", ".")
        self.git("commit", "-q", "-m", "upstream")

    def delta(self, *records):
        return {"base_commit": self.base_commit, "files": list(records or [BLUETOOTH])}

    def rebuild(self, delta, archive_files):
        return REBUILD.upstream_delta(
            self.checkout, delta, archive_with(archive_files), self.patch, self.base_patch
        )

    def test_exact_python_delta_is_overlaid(self):
        self.commit()
        overlay = self.rebuild(self.delta(), {"asahi_firmware/bluetooth.py": b"old\n"})
        self.assertEqual(overlay, {"asahi_firmware/bluetooth.py": b"new\n"})

    def test_patched_delta_is_rebuilt_from_base_and_new_with_the_patch(self):
        self.write("src/main.py", MAIN_NEW)
        self.commit()
        overlay = self.rebuild(
            self.delta(BLUETOOTH, MAIN),
            {"asahi_firmware/bluetooth.py": b"old\n", "main.py": MAIN_BASE_PATCHED},
        )
        self.assertEqual(
            overlay, {"asahi_firmware/bluetooth.py": b"new\n", "main.py": MAIN_NEW_PATCHED}
        )
        self.assertEqual((self.checkout / "src/main.py").read_bytes(), MAIN_NEW)
        self.assertEqual(self.git("status", "--porcelain", "--untracked-files=all"), "")

    def test_src_files_map_to_the_archive_root(self):
        self.write("src/util.py", b"new\n")
        self.commit()
        overlay = self.rebuild(
            self.delta(BLUETOOTH, record("src/util.py", b"base\n", b"new\n")),
            {"asahi_firmware/bluetooth.py": b"old\n", "util.py": b"base\n"},
        )
        self.assertEqual(overlay["util.py"], b"new\n")
        self.assertNotIn("src/util.py", overlay)

    def test_archive_without_the_mapped_file_is_rejected(self):
        self.write("src/util.py", b"new\n")
        self.commit()
        with self.assertRaisesRegex(ValueError, "does not ship upstream file: src/util.py"):
            self.rebuild(
                self.delta(BLUETOOTH, record("src/util.py", b"base\n", b"new\n")),
                {"asahi_firmware/bluetooth.py": b"old\n", "src/util.py": b"base\n"},
            )

    def test_base_engine_without_the_downstream_patch_is_rejected(self):
        self.write("src/main.py", MAIN_NEW)
        self.commit()
        with self.assertRaisesRegex(ValueError, "base engine differs.*src/main.py"):
            self.rebuild(
                self.delta(BLUETOOTH, MAIN),
                {"asahi_firmware/bluetooth.py": b"old\n", "main.py": MAIN_BASE},
            )

    def test_base_keeps_the_patch_it_was_built_with(self):
        # The current patch has moved on; the base is still rebuilt with its own patch and must
        # match what the base engine shipped.
        self.patch.write_text(PATCH.replace("+import omarchy_runtime", "+import omarchy_neo"))
        self.write("src/main.py", MAIN_NEW)
        self.commit()
        current = MAIN_NEW.replace(b"import os\n", b"import os\nimport omarchy_neo\n")
        overlay = self.rebuild(
            self.delta(BLUETOOTH, {**MAIN, "sha256": digest(current)}),
            {"asahi_firmware/bluetooth.py": b"old\n", "main.py": MAIN_BASE_PATCHED},
        )
        self.assertEqual(overlay["main.py"], current)

    def test_base_rebuilt_with_the_current_patch_is_rejected(self):
        self.patch.write_text(PATCH.replace("+import omarchy_runtime", "+import omarchy_neo"))
        self.base_patch.write_text(PATCH.replace("+import omarchy_runtime", "+import omarchy_neo"))
        self.write("src/main.py", MAIN_NEW)
        self.commit()
        with self.assertRaisesRegex(ValueError, "patched upstream delta digest mismatch"):
            self.rebuild(
                self.delta(BLUETOOTH, MAIN),
                {"asahi_firmware/bluetooth.py": b"old\n", "main.py": MAIN_BASE_PATCHED},
            )

    def test_patched_content_must_match_lock(self):
        self.write("src/main.py", MAIN_NEW)
        self.commit()
        with self.assertRaisesRegex(ValueError, "patched upstream delta digest mismatch"):
            self.rebuild(
                self.delta(BLUETOOTH, {**MAIN, "sha256": digest(MAIN_NEW)}),
                {"asahi_firmware/bluetooth.py": b"old\n", "main.py": MAIN_BASE_PATCHED},
            )

    def test_patch_that_no_longer_applies_is_rejected(self):
        moved = MAIN_NEW.replace(b"import os\n", b"import sys\n")
        self.write("src/main.py", moved)
        self.commit()
        with self.assertRaisesRegex(ValueError, "downstream patch does not apply"):
            self.rebuild(
                self.delta(BLUETOOTH, record("src/main.py", MAIN_BASE, moved,
                                             (MAIN_BASE_PATCHED, MAIN_NEW_PATCHED))),
                {"asahi_firmware/bluetooth.py": b"old\n", "main.py": MAIN_BASE_PATCHED},
            )

    def test_patch_coverage_must_match_lock(self):
        self.write("src/main.py", MAIN_NEW)
        self.commit()
        with self.assertRaisesRegex(ValueError, "patch coverage differs"):
            self.rebuild(
                self.delta(BLUETOOTH, record("src/main.py", MAIN_BASE, MAIN_NEW)),
                {"asahi_firmware/bluetooth.py": b"old\n", "main.py": MAIN_BASE},
            )

    def test_non_python_delta_is_rejected(self):
        self.write("m1n1/Makefile", b"changed\n")
        self.commit()
        with self.assertRaisesRegex(ValueError, "Python only: m1n1/Makefile"):
            self.rebuild(
                self.delta(BLUETOOTH, record("m1n1/Makefile", b"", b"changed\n")),
                {"asahi_firmware/bluetooth.py": b"old\n"},
            )

    def test_unlisted_upstream_change_is_rejected(self):
        self.write("m1n1/Makefile", b"changed\n")
        self.commit()
        with self.assertRaisesRegex(ValueError, "differ from the source lock"):
            self.rebuild(self.delta(), {"asahi_firmware/bluetooth.py": b"old\n"})

    def test_listed_but_unchanged_file_is_rejected(self):
        self.commit()
        with self.assertRaisesRegex(ValueError, "differ from the source lock"):
            self.rebuild(
                self.delta(BLUETOOTH, MAIN),
                {"asahi_firmware/bluetooth.py": b"old\n", "main.py": MAIN_BASE_PATCHED},
            )

    def test_base_engine_built_from_other_source_is_rejected(self):
        self.commit()
        with self.assertRaisesRegex(ValueError, "base engine differs"):
            self.rebuild(self.delta(), {"asahi_firmware/bluetooth.py": b"other\n"})

    def test_upstream_content_must_match_lock(self):
        self.commit()
        with self.assertRaisesRegex(ValueError, "upstream delta digest mismatch"):
            self.rebuild(
                self.delta({**BLUETOOTH, "upstream_sha256": digest(b"unexpected\n"),
                            "sha256": digest(b"unexpected\n")}),
                {"asahi_firmware/bluetooth.py": b"old\n"},
            )

class BaseIdentityTest(unittest.TestCase):
    def lock(self, base_sha256=None, base_commit=None):
        return {"incremental_build": {
            "base_sha256": base_sha256 or REBUILD.BASE_SHA256,
            "base_source_commit": REBUILD.BASE_SOURCE_COMMIT,
            "upstream_delta": {"base_commit": base_commit or REBUILD.BASE_COMMIT, "files": []},
        }}

    def setUp(self):
        self.data = b"deployed base engine"
        self.saved = REBUILD.BASE_SHA256
        REBUILD.BASE_SHA256 = digest(self.data)

    def tearDown(self):
        REBUILD.BASE_SHA256 = self.saved

    def test_pinned_base_and_commit_are_accepted(self):
        REBUILD.require_base(self.data, self.lock())

    def test_other_base_archive_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "exact published omarchy.28 engine"):
            REBUILD.require_base(b"another engine", self.lock())

    def test_delta_from_another_upstream_commit_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "different base"):
            REBUILD.require_base(self.data, self.lock(base_commit="99dff2e968dafcabc2a940865b051e91ffcfafd3"))

    def test_lock_naming_another_base_archive_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "different base"):
            REBUILD.require_base(self.data, self.lock(base_sha256="0" * 64))


class CanonicalArchiveHeaderTests(unittest.TestCase):
    def test_pax_timestamp_has_one_header_without_mutating_the_input(self):
        member = tarfile.TarInfo("./directory/")
        member.type = tarfile.DIRTYPE
        member.mode = 0o755
        member.mtime = 1786436181.125
        member.pax_headers = {"mtime": "1786436181.125", "atime": "1786436181.5"}
        canonical = REBUILD.canonical_member(member)
        self.assertEqual(canonical.mtime, 1786436181)
        self.assertEqual(canonical.pax_headers, {"atime": "1786436181.5"})
        self.assertEqual(member.mtime, 1786436181.125)
        self.assertIn("mtime", member.pax_headers)
        data = canonical.tobuf(format=tarfile.PAX_FORMAT)
        self.assertEqual(hashlib.sha256(data).hexdigest(),
                         "53ba00026f5c20a4a0f58bce194f9287225a029fc5d0a76c8668643d1feff007")


def gzipped_tar_with(files, *, links=(), dirs=()):
    raw = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=9) as gz:
        with tarfile.open(fileobj=gz, mode="w|", format=tarfile.PAX_FORMAT) as archive:
            for dirname in dirs:
                member = tarfile.TarInfo(dirname)
                member.type = tarfile.DIRTYPE
                member.mode = 0o755
                member.mtime = 1786436181
                archive.addfile(member)
            for name, content in files.items():
                member = tarfile.TarInfo(name)
                member.mode = 0o644
                member.mtime = 1786436181
                member.size = len(content)
                archive.addfile(member, io.BytesIO(content))
            for name, kind, target in links:
                member = tarfile.TarInfo(name)
                member.type = kind
                member.linkname = target
                member.mtime = 1786436181
                archive.addfile(member)
    return raw.getvalue()


def tar_member_records(path):
    """Return all archive members (preserving duplicates, hardlinks, and symlinks)."""
    records = []
    with tarfile.open(path, mode="r:gz") as archive:
        for member in archive.getmembers():
            data = archive.extractfile(member).read() if member.isfile() else None
            records.append((member.name, member.type, member.linkname, data))
    return records


def tar_member_map(path):
    records = tar_member_records(path)
    names = [name.removeprefix("./") for name, _, _, _ in records]
    assert len(names) == len(set(names)), f"duplicate archive members found: {names}"
    return {
        name.removeprefix("./"): data
        for name, kind, _, data in records
        if kind == tarfile.REGTYPE
    }


class ExcludeMembersRepackTests(unittest.TestCase):
    MACHO_PATH = "Frameworks/Python.framework/Versions/3.13/Python"
    MACHO_BYTES = b"\xcf\xfa\xed\xfe" + b"synthetic-macho-runtime"

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.macho_pin = {self.MACHO_PATH: digest(self.MACHO_BYTES)}
        self.base_files = {
            "./omarchy_planner.py": b"stale planner\n",
            "./omarchy_planner.pyc": b"stale legacy pyc",
            "./omarchy_planner.pyo": b"stale legacy pyo",
            "./._omarchy_planner.py": b"appledouble",
            "./__pycache__/omarchy_planner.cpython-313.pyc": b"stale pycache",
            "./__pycache__/omarchy_planner.cpython-313.opt-1.pyc": b"stale opt pycache",
            "./__pycache__/._omarchy_planner.cpython-313.pyc": b"appledouble pyc",
            "./__pycache__/omarchy_planner.extra.cpython-313.pyc": b"keep dotted sibling pyc",
            "./omarchy_planner_v2.py": b"keep sibling\n",
            "./__pycache__/omarchy_planner_v2.cpython-313.pyc": b"keep sibling pyc",
            "./pkg/obsolete.py": b"stale nested\n",
            "./pkg/obsolete.pyc": b"stale nested pyc",
            "./pkg/._obsolete.py": b"appledouble nested",
            "./pkg/__pycache__/obsolete.cpython-313.pyc": b"stale nested pycache",
            "./other/obsolete.py": b"keep other dir\n",
            "./other/__pycache__/obsolete.cpython-313.pyc": b"keep other dir pyc",
            "./stub.py": b"keep stub\n",
            "./__pycache__/stub.cpython-313.pyc": b"keep stub pyc",
            "./" + self.MACHO_PATH: self.MACHO_BYTES,
        }
        self.base_links = (
            ("./Frameworks/Python.framework/Versions/Current", tarfile.SYMTYPE, "3.13"),
        )
        self.base_bytes = gzipped_tar_with(self.base_files, links=self.base_links)

    def test_excluded_python_and_pycache_members_are_stripped_surgically(self):
        output = self.root / "repacked.tar.gz"
        overlay = {"omarchy_stub_worker.py": b"new worker\n"}
        REBUILD.repack_archive(
            self.base_bytes,
            overlay,
            output,
            exclude_members=["omarchy_planner.py", "pkg/obsolete.py"],
            macho_paths=self.macho_pin,
        )
        records = tar_member_records(output)
        members = tar_member_map(output)
        # All excluded .py, .pyc/.pyo, __pycache__/*.pyc, and ._ sidecars are stripped.
        for stripped in (
            "omarchy_planner.py",
            "omarchy_planner.pyc",
            "omarchy_planner.pyo",
            "._omarchy_planner.py",
            "__pycache__/omarchy_planner.cpython-313.pyc",
            "__pycache__/omarchy_planner.cpython-313.opt-1.pyc",
            "__pycache__/._omarchy_planner.cpython-313.pyc",
            "pkg/obsolete.py",
            "pkg/obsolete.pyc",
            "pkg/._obsolete.py",
            "pkg/__pycache__/obsolete.cpython-313.pyc",
        ):
            self.assertNotIn(stripped, members)

        # Unrelated siblings, dotted sibling bytecode, same-stem files in other dirs,
        # framework symlinks, Mach-O, and overlay stay intact.
        for kept in (
            "__pycache__/omarchy_planner.extra.cpython-313.pyc",
            "omarchy_planner_v2.py",
            "__pycache__/omarchy_planner_v2.cpython-313.pyc",
            "other/obsolete.py",
            "other/__pycache__/obsolete.cpython-313.pyc",
            "stub.py",
            "__pycache__/stub.cpython-313.pyc",
            self.MACHO_PATH,
            "omarchy_stub_worker.py",
        ):
            self.assertIn(kept, members)
        self.assertTrue(
            any(
                name == "./Frameworks/Python.framework/Versions/Current"
                and kind == tarfile.SYMTYPE
                and target == "3.13"
                for name, kind, target, _ in records
            )
        )
        self.assertEqual(
            REBUILD.VERIFY.verify_archive_exclusions(
                output, ["omarchy_planner.py", "pkg/obsolete.py"]
            ),
            [],
        )

    def test_t1_existing_output_file_is_preserved_on_file_exists_error(self):
        existing = self.root / "already-exists.tar.gz"
        existing.write_bytes(b"preserve-existing-artifact")
        with self.assertRaises(FileExistsError):
            REBUILD.repack_archive(
                self.base_bytes,
                {},
                existing,
                exclude_members=["omarchy_planner.py"],
                macho_paths=self.macho_pin,
            )
        self.assertTrue(existing.exists())
        self.assertEqual(existing.read_bytes(), b"preserve-existing-artifact")

    def test_b11_dot_and_appledouble_root_entries_matching_dot28_do_not_crash(self):
        # Real .28 tarballs start with './._.' and '.' directory root entries.
        dot28_like = gzipped_tar_with(
            {
                "./._.": b"appledouble-root",
                **self.base_files,
                "./__pycache__/omarchy_planner.cpython-313.opt-12.pyc": b"opt-12 bytecode",
            },
            links=self.base_links,
            dirs=(".", "./", "./pkg", "./__pycache__"),
        )
        output = self.root / "dot28-repacked.tar.gz"
        REBUILD.repack_archive(
            dot28_like,
            {"omarchy_stub_worker.py": b"worker\n"},
            output,
            exclude_members=["omarchy_planner.py", "pkg/obsolete.py"],
            macho_paths=self.macho_pin,
        )
        records = tar_member_records(output)
        names = [name for name, _, _, _ in records]
        self.assertIn(".", names)
        self.assertIn("./._.", names)
        self.assertNotIn("./omarchy_planner.py", names)
        self.assertNotIn("./__pycache__/omarchy_planner.cpython-313.opt-12.pyc", names)
        self.assertNotIn("./pkg/obsolete.py", names)
        self.assertEqual(
            REBUILD.VERIFY.verify_archive_exclusions(
                output, ["omarchy_planner.py", "pkg/obsolete.py"]
            ),
            [],
        )
        self.assertFalse(REBUILD.should_exclude_member(".", frozenset({"omarchy_planner.py"})))
        self.assertFalse(REBUILD.should_exclude_member("./", frozenset({"omarchy_planner.py"})))
        self.assertFalse(REBUILD.should_exclude_member("./._.", frozenset({"omarchy_planner.py"})))
        with self.assertRaises(ValueError):
            REBUILD.VERIFY.canonicalize_archive_member("")

    def test_t3_b13_aliases_parent_relative_hardlinks_indirect_chains_and_invalid_links(self):
        aliased_base = gzipped_tar_with(
            {
                "./._.": b"appledouble-root",
                **self.base_files,
                "./pkg/./obsolete.py": b"alias dot\n",
                "pkg//obsolete.py": b"alias slash\n",
                "./._chain_b.py": b"appledouble for indirect chain link",
            },
            links=(
                *self.base_links,
                ("./alias_hard.py", tarfile.LNKTYPE, "./pkg/./obsolete.py"),
                ("./parent_rel_hard.py", tarfile.LNKTYPE, "./pkg/sub/../obsolete.py"),
                ("./pkg/alias_sym.py", tarfile.SYMTYPE, "obsolete.py"),
                ("./top_alias_sym.py", tarfile.SYMTYPE, "pkg/obsolete.py"),
                # Indirect 3-hop chain: chain_c -> chain_b -> chain_a -> pkg/obsolete.py
                ("./chain_a.py", tarfile.SYMTYPE, "pkg/obsolete.py"),
                ("./chain_b.py", tarfile.LNKTYPE, "./chain_a.py"),
                ("./chain_c.py", tarfile.SYMTYPE, "chain_b.py"),
            ),
            dirs=(".",),
        )
        output = self.root / "stripped-aliases.tar.gz"
        REBUILD.repack_archive(
            aliased_base,
            {},
            output,
            exclude_members=["pkg/obsolete.py"],
            macho_paths=self.macho_pin,
        )
        records = tar_member_records(output)
        all_names = [name for name, _, _, _ in records]
        for forbidden in (
            "./pkg/obsolete.py",
            "./pkg/./obsolete.py",
            "pkg//obsolete.py",
            "./alias_hard.py",
            "./parent_rel_hard.py",
            "./pkg/alias_sym.py",
            "./top_alias_sym.py",
            "./chain_a.py",
            "./chain_b.py",
            "./chain_c.py",
            "./._chain_b.py",
        ):
            self.assertNotIn(forbidden, all_names)
        self.assertEqual(
            REBUILD.VERIFY.verify_archive_exclusions(output, ["pkg/obsolete.py"]),
            [],
        )

        # verify_archive_exclusions catches surviving aliases and indirect chains on unstripped archives.
        unstripped = self.root / "unstripped.tar.gz"
        unstripped.write_bytes(aliased_base)
        findings = REBUILD.VERIFY.verify_archive_exclusions(unstripped, ["pkg/obsolete.py"])
        self.assertGreaterEqual(len(findings), 10)

        # B13: invalid/escaping/absolute hardlink & symlink targets must FAIL CLOSED.
        for bad_name, bad_kind, bad_target in (
            ("./bad_hard_escape.py", tarfile.LNKTYPE, "../etc/passwd"),
            ("./bad_hard_abs.py", tarfile.LNKTYPE, "/etc/passwd"),
            ("./bad_hard_empty.py", tarfile.LNKTYPE, ""),
            ("./bad_sym_escape.py", tarfile.SYMTYPE, "../../etc/passwd"),
            ("./bad_sym_abs.py", tarfile.SYMTYPE, "/etc/passwd"),
        ):
            with self.subTest(bad_name=bad_name, bad_target=bad_target):
                bad_archive = gzipped_tar_with(
                    self.base_files,
                    links=(*self.base_links, (bad_name, bad_kind, bad_target)),
                )
                bad_out = self.root / f"fail-{Path(bad_name).stem}.tar.gz"
                with self.assertRaises(ValueError):
                    REBUILD.repack_archive(
                        bad_archive,
                        {},
                        bad_out,
                        exclude_members=["pkg/obsolete.py"],
                        macho_paths=self.macho_pin,
                    )
                self.assertFalse(bad_out.exists())
                bad_in = self.root / f"verify-{Path(bad_name).stem}.tar.gz"
                bad_in.write_bytes(bad_archive)
                bad_findings = REBUILD.VERIFY.verify_archive_exclusions(
                    bad_in, ["pkg/obsolete.py"]
                )
                self.assertTrue(
                    any("link target" in f for f in bad_findings),
                    bad_findings,
                )

    def test_empty_exclude_members_preserves_exact_legacy_output_bytes(self):
        out_default = self.root / "legacy-default.tar.gz"
        out_empty = self.root / "legacy-empty.tar.gz"
        overlay = {"omarchy_stub_worker.py": b"new worker\n"}
        REBUILD.repack_archive(
            self.base_bytes, overlay, out_default, macho_paths=self.macho_pin
        )
        REBUILD.repack_archive(
            self.base_bytes,
            overlay,
            out_empty,
            exclude_members=[],
            macho_paths=self.macho_pin,
        )
        self.assertEqual(out_default.read_bytes(), out_empty.read_bytes())
        members = tar_member_map(out_default)
        self.assertIn("omarchy_planner.py", members)
        self.assertIn("__pycache__/omarchy_planner.cpython-313.pyc", members)

    def test_t2_t4_protected_runtime_non_python_overlay_delta_and_macho_conflicts_fail_closed(self):
        # Conflict with overlay
        with self.assertRaisesRegex(ValueError, "conflicts with overlay"):
            REBUILD.repack_archive(
                self.base_bytes,
                {"omarchy_planner.py": b"fresh\n"},
                self.root / "conflict-overlay.tar.gz",
                exclude_members=["omarchy_planner.py"],
                macho_paths=self.macho_pin,
            )

        # Conflict with upstream_delta via resolve_exclude_members
        with self.assertRaisesRegex(ValueError, "conflicts with upstream_delta"):
            REBUILD.resolve_exclude_members(
                None,
                ["main.py"],
                overlay_names=[],
                delta_names=["main.py"],
                macho_paths=set(self.macho_pin),
            )

        # T2, T4 & B12: protected Phase 4 runtime deps, Frameworks/, step2/, non-.py, traversal, duplicates
        for bad_list in (
            ["stub.py"],
            ["diskutil.py"],
            ["system.py"],
            ["util.py"],
            ["urlcache.py"],
            ["m1n1.py"],
            ["asahi_firmware/core.py"],
            ["asahi_firmware/cpio.py"],
            ["Frameworks/Python.framework/Versions/Current"],
            ["Frameworks/Python.framework/Versions/3.13/lib/python3.13/os.py"],
            ["step2/step2.sh"],
            ["installer_data.json"],
            ["logo.icns"],
            ["osinstall.py"],
            ["osenum.py"],
            ["version.tag"],
            ["engine-capabilities.json"],
            ["m1n1/data/bootlogo_48.bin"],
            ["notes.txt"],
            ["../omarchy_planner.py"],
            ["pkg/../omarchy_planner.py"],
            ["/omarchy_planner.py"],
            ["./omarchy_planner.py"],
            ["pkg/"],
            ["pkg\\obsolete.py"],
            ["omarchy_planner.py", "omarchy_planner.py"],
        ):
            with self.subTest(bad_list=bad_list):
                with self.assertRaises(ValueError):
                    REBUILD.repack_archive(
                        self.base_bytes,
                        {},
                        self.root / "bad-path.tar.gz",
                        exclude_members=bad_list,
                        macho_paths=self.macho_pin,
                    )

        # Excluding a pinned Mach-O in runtime-macho.json fails closed
        with self.assertRaisesRegex(ValueError, "native Mach-O"):
            REBUILD.repack_archive(
                self.base_bytes,
                {},
                self.root / "macho-conflict.tar.gz",
                exclude_members=[self.MACHO_PATH],
                macho_paths=self.macho_pin,
            )

        # Excluding an unpinned Mach-O disguised with a .py name fails closed and cleans up output
        base_with_extra_macho = gzipped_tar_with(
            {
                **self.base_files,
                "./unpinned.py": b"\xce\xfa\xed\xfe" + b"macho",
            },
            links=self.base_links,
        )
        unpinned_output = self.root / "unpinned-macho.tar.gz"
        with self.assertRaisesRegex(ValueError, "native Mach-O"):
            REBUILD.repack_archive(
                base_with_extra_macho,
                {},
                unpinned_output,
                exclude_members=["unpinned.py"],
                macho_paths=self.macho_pin,
            )
        self.assertFalse(unpinned_output.exists())

    def test_should_exclude_member_handles_dot_slash_bare_and_pep3147_pycache(self):
        excluded = frozenset({"omarchy_planner.py", "pkg/obsolete.py"})
        for name in (
            "./omarchy_planner.py",
            "omarchy_planner.py",
            "./pkg/./obsolete.py",
            "pkg//obsolete.py",
            "./__pycache__/omarchy_planner.cpython-313.pyc",
            "__pycache__/omarchy_planner.cpython-313.pyc",
            "./pkg/obsolete.py",
            "pkg/obsolete.py",
            "./pkg/__pycache__/obsolete.cpython-313.pyc",
            "pkg/__pycache__/obsolete.cpython-313.opt-2.pyc",
            "./pkg/obsolete.pyc",
            "pkg/obsolete.pyo",
        ):
            self.assertTrue(REBUILD.should_exclude_member(name, excluded), name)
        for kept in (
            "./omarchy_planner_extra.py",
            "./__pycache__/omarchy_planner_extra.cpython-313.pyc",
            "./__pycache__/omarchy_planner.extra.cpython-313.pyc",
            "./other/__pycache__/obsolete.cpython-313.pyc",
            "./stub.py",
        ):
            self.assertFalse(REBUILD.should_exclude_member(kept, excluded), kept)

    def test_cli_exposes_repeatable_exclude_member_flag(self):
        result = subprocess.run(
            ["python3", str(MODULE_PATH), "--help"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("--exclude-member", result.stdout)

    def test_verify_source_lock_exclude_members_validation_and_current_lock_validity(self):
        engine_root = Path(__file__).resolve().parents[1]
        current_lock = json.loads((engine_root / "source-lock.json").read_text(encoding="utf-8"))
        macho_paths = REBUILD.VERIFY.load_runtime_macho_paths(engine_root)

        # Current Engine/source-lock.json omits exclude_members and validates cleanly.
        self.assertEqual(
            REBUILD.VERIFY.require_exclude_members(current_lock, macho_paths=macho_paths),
            (),
        )
        REBUILD.VERIFY.require_validation_artifact(current_lock["validation_artifact"])
        REBUILD.VERIFY.require_m1n1_branding_overlay(current_lock["downstream_overlay"]["files"])

        # Adding a non-overlapping obsolete .py module passes lock validation.
        lock_with_exclude = {
            **current_lock,
            "incremental_build": {
                **current_lock["incremental_build"],
                "exclude_members": ["obsolete_removed_module.py"],
            },
        }
        self.assertEqual(
            REBUILD.VERIFY.require_exclude_members(lock_with_exclude, macho_paths=macho_paths),
            ("obsolete_removed_module.py",),
        )

        # T2, T4 & B12: protected runtime/hook/worker members, asahi_firmware/, Frameworks, non-.py, overlaps fail closed.
        for bad_excludes, pattern in (
            (["omarchy_planner.py"], "overlaps downstream_overlay"),
            (["main.py"], "overlaps upstream_delta"),
            (["stub.py"], "protected runtime member"),
            (["diskutil.py"], "protected runtime member"),
            (["system.py"], "protected runtime member"),
            (["util.py"], "protected runtime member"),
            (["urlcache.py"], "protected runtime member"),
            (["m1n1.py"], "protected runtime member"),
            (["asahi_firmware/core.py"], "protected runtime path"),
            (["asahi_firmware/bluetooth.py"], "protected runtime path"),
            (["osinstall.py"], "protected runtime member"),
            (["osenum.py"], "protected runtime member"),
            (["version.tag"], "protected runtime member"),
            (["engine-capabilities.json"], "protected runtime member"),
            (["installer_data.json"], "protected runtime member"),
            (["logo.icns"], "protected runtime member"),
            (["Frameworks/Python.framework/Versions/Current"], "protected runtime path"),
            (["step2/step2.sh"], "protected runtime path"),
            (["readme.txt"], "Python \\(\\.py\\) modules only"),
            ([next(iter(macho_paths))], "native Mach-O"),
            ("omarchy_planner.py", "must be a list"),
            (["../escape.py"], "non-canonical"),
            (["dup.py", "dup.py"], "duplicate"),
        ):
            with self.subTest(bad_excludes=bad_excludes):
                bad_lock = {
                    **current_lock,
                    "incremental_build": {
                        **current_lock["incremental_build"],
                        "exclude_members": bad_excludes,
                    },
                }
                with self.assertRaisesRegex(ValueError, pattern):
                    REBUILD.VERIFY.require_exclude_members(bad_lock, macho_paths=macho_paths)


if __name__ == "__main__":
    unittest.main()
