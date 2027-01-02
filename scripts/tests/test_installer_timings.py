"""Portable checks for the cold/warm Stage 1 timing report."""

import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/installer-timings.py"
with patch.object(sys, "path", [str(ROOT / "Engine/overlay/src"), *sys.path]):
    import omarchy_image


def timing(phase, seconds, outcome="completed", **detail):
    return dict(phase=phase, seconds=seconds, outcome=outcome, **detail)


class TimingReportTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.cold = Path(temporary.name) / "cold.performance.jsonl"
        self.warm = Path(temporary.name) / "warm.performance.jsonl"
        self.write(self.cold, timing("preflight", 3.5))
        self.write(self.warm, timing("preflight", 2))

    def write(self, path, *records):
        path.write_text("".join(json.dumps(item) + "\n" for item in records))

    def report(self, *options, success=True):
        result = subprocess.run([sys.executable, "-I", str(SCRIPT),
                                 "--cold", str(self.cold), "--warm", str(self.warm), *options],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0 if success else 2, result.stderr)
        if not success:
            self.assertEqual(result.stdout, "")
            self.assertNotIn("Traceback", result.stderr)
            return result.stderr
        return " ".join(result.stdout.split())

    def test_swift_and_engine_flush_are_counted_once(self):
        # Python nests the flush inside write. Capture real output without opening a device.
        info = SimpleNamespace(name="disk0s6", size=4096, uuid="ABCD")
        data = b"x" * info.size
        with zipfile.ZipFile(io.BytesIO(), "w") as package:
            package.writestr("boot.img", data)
            clock = iter([0, 8, 10, 11, 12, 15])
            with patch.dict(os.environ, OMARCHY_PERFORMANCE_LOG=str(self.cold)), \
                 patch.object(omarchy_image, "time", SimpleNamespace(monotonic=lambda: next(clock))):
                omarchy_image.write_image(package, "boot.img", info, opener=lambda _: io.BytesIO(),
                                         flush=lambda _: None)
                omarchy_image.hash_target(lambda _: io.BytesIO(data), info.name, info.size)
        # NativeRawPartitionWriter emits write first, then a separate flush.
        self.write(self.warm, timing("preflight", 2),
                   timing("image_write", 6, image="boot.img", bytes=4096),
                   timing("image_flush", 1, image="boot.img", bytes=4096),
                   timing("image_readback", 4, partition="disk1s7", bytes=4096),
                   timing("install_stub_and_esp", 18))
        before = self.cold.read_bytes(), self.warm.read_bytes()
        result = self.report()
        self.assertIn("preflight 3.500 2.000 -1.500", result)
        self.assertIn("boot.img (4096 B) write + flush 11.000 7.000 -4.000", result)
        self.assertIn("boot.img (4096 B) flush 2.000 1.000 -1.000", result)
        self.assertIn("readback (4096 B) 3.000 4.000 +1.000", result)
        self.assertIn("install_stub_and_esp - 18.000 -", result)
        self.assertNotIn("disk", result)
        self.assertEqual(before, (self.cold.read_bytes(), self.warm.read_bytes()))

    def test_partial_and_retried_work_does_not_produce_a_delta(self):
        self.write(self.cold, timing("preflight", 1, "failed"), timing("preflight", 2),
                   timing("prepare_target", 5, "failed"), timing("image_write", 3, image="root.img", bytes=8192),
                   timing("firmware_extract", 1, warning="private value"))
        self.write(self.warm, timing("preflight", 3), timing("prepare_target", 4),
                   timing("image_write", 2, image="root.img", bytes=8192),
                   timing("image_flush", 1, image="root.img", bytes=8192))
        result = self.report()
        self.assertIn("preflight 1.000!,2.000 3.000 -", result)
        self.assertIn("prepare_target 5.000! 4.000 -", result)
        self.assertIn("root.img (8192 B) write + flush - 3.000 -", result)
        self.assertNotIn("private value", result)

    def test_different_sizes_and_failed_flush_do_not_compare(self):
        self.write(self.cold, timing("image_write", 2, image="root.img", bytes=8192),
                   timing("image_flush", 1, "failed", image="root.img", bytes=8192))
        self.write(self.warm, timing("image_write", 12, image="root.img", bytes=16384),
                   timing("image_flush", 2, image="root.img", bytes=16384))
        result = self.report()
        self.assertIn("root.img (8192 B) flush 1.000! - -", result)
        self.assertIn("root.img (16384 B) write + flush - 14.000 -", result)

    def test_optional_app_and_helper_timings_exclude_unrelated_log_content(self):
        log = self.cold.with_suffix(".log")
        log.write_text("private value\n"
                       "app phase=app_handoff seconds=3.250000 completed=true\n"
                       "helper phase=credential_validation seconds=0.500000 completed=false\n"
                       "helper phase=helper_import seconds=1.5 completed=1\n")
        result = self.report("--cold-log", str(log))
        self.assertIn("app_handoff 3.250 - -", result)
        self.assertIn("credential_validation 0.500! - -", result)
        self.assertIn("helper_import 1.500 - -", result)
        self.assertNotIn("private value", result)

    def test_no_pair_across_interruptions_or_repeated_writes(self):
        write = timing("image_write", 5, image="boot.img", bytes=4096)
        flush = timing("image_flush", 2, image="boot.img", bytes=4096)
        self.write(self.cold, write, timing("preflight", 1), flush)
        self.write(self.warm, write, write, flush)
        result = self.report()
        self.assertIn("boot.img (4096 B) unpaired write 5.000 5.000,5.000 -", result)
        self.assertNotIn("write + flush", result)
        self.write(self.warm, write)
        self.assertIn("unpaired write 5.000 5.000 -", self.report())

    def test_rejects_same_run_and_unusable_log_exports(self):
        self.assertIn("separate cold and warm", self.report("--warm", str(self.cold), success=False))
        log = self.cold.with_suffix(".log")
        log.write_text("phase=helper_import seconds=1 completed=true\n")
        error = self.report("--warm-log", str(log), "--cold-log", str(log), success=False)
        self.assertIn("separate cold and warm", error)
        for message in ("unrelated", "phase=helper_import seconds=nan completed=1",
                        "phase=app_handoff seconds=0.1 completed=private"):
            with self.subTest(message=message):
                log.write_text(message + "\n")
                error = self.report("--warm-log", str(log), success=False)
                self.assertNotIn(message, error)

    def test_bad_input_does_not_print_log_content_or_a_partial_report(self):
        for bad in (None, {}, timing("preflight", True), timing("preflight", -1), timing("preflight", float("nan")),
                    timing("prepare_target", float("inf")), timing("prepare_target", 1, "other"),
                    timing("image_flush", 1, image="private value", bytes=4096),
                    timing("image_readback", 1, bytes=False)):
            with self.subTest(record=bad):
                self.write(self.warm, timing("preflight", 3), bad)
                error = self.report(success=False)
                self.assertIn("line 2", error)
                self.assertNotIn("private value", error)
        for data in (b"", b"private value", b"\xff", b'{"phase":'):
            with self.subTest(data=data):
                self.warm.write_bytes(data)
                error = self.report(success=False)
                self.assertNotIn("private value", error)


if __name__ == "__main__":
    unittest.main()
