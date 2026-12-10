#!/usr/bin/env python3
"""Inspection across set shapes: closure packages, runtime layouts, the test-image pin and device-tree coverage."""
import json
import re
import tempfile
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from inspection_support import inspection, fixtures, SUBVOLUMES  # noqa: E402


class ClosureInspectionTest(unittest.TestCase):
    """A set that carries the Apple default set's closure from a channel."""

    def test_runtime_may_change_a_closure_packages_files(self):
        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            signer = fixtures.Signer(base / "signer")
            try:
                contents = fixtures.default_contents()
                contents["yaru-icon-theme"] = {"usr/share/icons/Yaru/scalable/actions/go-next-symbolic.svg": b"<svg/>"}
                receipt = fixtures.make_set(base / "set", signer, versions={"yaru-icon-theme": "26.04-1"},
                                            contents=contents, names=[*fixtures.VERSIONS, "yaru-icon-theme"])
                candidates = base / "candidates"
                fixtures.import_set(base / "set", candidates, signer, receipt)
                root = base / "root"
                fixtures.make_root(root, candidates)
                (root / ".snapshots").chmod(0o750)
                SUBVOLUMES.clear()
                SUBVOLUMES.add(root / ".snapshots")
                (root / "usr/share/icons/Yaru/scalable/actions/go-next-symbolic.svg").write_bytes(b"<svg restyled/>")
                report = inspection.inspect(root, candidates, "edge", trust=signer.trust)
                self.assertEqual(report["checks"]["candidate-files"]["result"], "passed", report["checks"]["candidate-files"])
                self.assertEqual(report["checks"]["candidate-versions"]["result"], "passed")
                self.assertIn("of the 16 required packages", report["checks"]["candidate-files"]["detail"])
                (root / "usr/share/icons/Yaru/scalable/actions/go-next-symbolic.svg").unlink()
                local = next((root / "var/lib/pacman/local").glob("yaru-icon-theme-*"))
                (local / "desc").write_text((local / "desc").read_text().replace("26.04-1", "26.04-2"))
                report = inspection.inspect(root, candidates, "edge", trust=signer.trust)
                self.assertEqual(report["checks"]["candidate-versions"]["result"], "failed")
            finally:
                signer.close()
                for path in base.rglob("*"):
                    if path.is_dir() and not path.is_symlink():
                        path.chmod(0o700)


class RuntimeLayoutInspectionTest(unittest.TestCase):
    """Images built from each runtime layout the builder takes (fixtures.RUNTIME_LAYOUTS)."""

    EXPECTED = {
        "e1b0e5e9b": ("omarchy-aarch64-apple.packages",
                      "the runtime's aarch64-apple edge pacman.conf and the runtime's aarch64-apple mirror list"),
        "5397950a2": ("omarchy-apple-silicon.packages",
                      "the runtime's apple-silicon edge pacman.conf and the runtime's aarch64 mirror list"),
    }

    def test_each_runtime_layout_passes_inspection(self):
        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            signer = fixtures.Signer(base / "signer")
            try:
                for layout, (apple_list, pacman) in self.EXPECTED.items():
                    with self.subTest(layout=layout):
                        work = base / layout
                        receipt = fixtures.make_set(work / "set", signer, contents=fixtures.default_contents(layout))
                        candidates = work / "candidates"
                        fixtures.import_set(work / "set", candidates, signer, receipt)
                        summary = __import__("json").loads((candidates / "import.json").read_text())
                        root = work / "root"
                        fixtures.make_root(root, candidates, layout)
                        factory = work / "factory"
                        fixtures.make_factory(factory, root, summary)
                        SUBVOLUMES.clear()
                        SUBVOLUMES.add(root / ".snapshots")
                        report = inspection.inspect(root, candidates, "edge", factory, trust=signer.trust)
                        failed = {name: check for name, check in report["checks"].items() if check["result"] != "passed"}
                        self.assertEqual(report["result"], "passed", failed)
                        self.assertEqual(report["apple_package_list"], apple_list)
                        self.assertIn(pacman, report["checks"]["pacman-config"]["detail"])
                        # The plain aarch64 template is not what the image installs.
                        template = root / "usr/share/omarchy/default/pacman/aarch64/pacman-edge.conf"
                        (root / "etc/pacman.conf").write_bytes(
                            fixtures.test_image_pin.render(template.read_bytes(), fixtures.test_image_pin.pinned(summary)))
                        report = inspection.inspect(root, candidates, "edge", factory, trust=signer.trust)
                        self.assertEqual(report["checks"]["pacman-config"]["result"], "failed")
            finally:
                signer.close()
                for path in base.rglob("*"):
                    if path.is_dir() and not path.is_symlink():
                        path.chmod(0o700)


class TestImagePinTest(unittest.TestCase):
    TEMPLATE = b"# pacman\n\n[options]\nArchitecture = auto\n\n[core]\nInclude = /etc/pacman.d/mirrorlist\n"

    def summary(self, candidate_only=True):
        return {"candidate_only": candidate_only, "packages": [
            {"name": "omarchy", "origin": "commit"}, {"name": "omarchy-settings", "origin": "commit"},
            {"name": "omarchy-mac", "origin": "commit"}, {"name": "omarchy-mac-boot", "origin": "channel " + "b" * 40},
            {"name": "linux-aurora", "origin": "channel"}, {"name": "uboot-aurora", "origin": "pull-request"},
            {"name": "hyprland", "origin": "channel"}]}

    def test_pins_only_what_the_source_commit_built(self):
        pin = fixtures.test_image_pin
        names = pin.pinned(self.summary())
        self.assertEqual(names, ["omarchy", "omarchy-mac", "omarchy-settings"])
        rendered = pin.render(self.TEMPLATE, names).decode()
        self.assertEqual(rendered, "# pacman\n\n[options]\n" + pin.MARK + "\n" + pin.REASON
                         + "\nIgnorePkg = omarchy omarchy-mac omarchy-settings\nArchitecture = auto\n\n[core]\n"
                         "Include = /etc/pacman.d/mirrorlist\n")

    def test_no_pin_outside_a_test_set(self):
        pin = fixtures.test_image_pin
        self.assertEqual(pin.pinned(self.summary(candidate_only=False)), [])
        self.assertEqual(pin.render(self.TEMPLATE, []), self.TEMPLATE)

    def test_drop_repository_removes_only_that_section(self):
        pin = fixtures.test_image_pin
        with_asahi = (
            b"[options]\nArchitecture = auto\n\n"
            b"[omarchy]\nServer = https://pkgs.omarchy.org/rc/$arch\n\n"
            b"[asahi-alarm]\nServer = https://github.com/asahi-alarm/asahi-alarm/releases/download/aarch64\n\n"
            b"[core]\nInclude = /etc/pacman.d/mirrorlist\n"
        )
        expected = (
            b"[options]\nArchitecture = auto\n\n"
            b"[omarchy]\nServer = https://pkgs.omarchy.org/rc/$arch\n\n"
            b"[core]\nInclude = /etc/pacman.d/mirrorlist\n"
        )
        self.assertEqual(pin.drop_repository(with_asahi, "asahi-alarm"), expected)
        self.assertEqual(pin.drop_repository(expected, "asahi-alarm"), expected)
        self.assertEqual(pin.render(with_asahi, [], ("asahi-alarm",)), expected)
        with self.assertRaisesRegex(ValueError, "refusing to drop"):
            pin.drop_repository(with_asahi, "options")

    def test_pins_a_platform_package_built_from_the_source_commit(self):
        summary = self.summary()
        summary["packages"].append({"name": "omarchy-mac-platform", "origin": "platform " + "c" * 40})
        summary["packages"].append({"name": "omarchy-mac-other", "origin": "platformless"})
        self.assertEqual(fixtures.test_image_pin.pinned(summary),
                         ["omarchy", "omarchy-mac", "omarchy-mac-platform", "omarchy-settings"])

    def test_template_needs_one_options_section(self):
        for template in (b"[core]\n", b"[options]\nArchitecture = auto\n\n[options]\nColor\n"):
            with self.assertRaisesRegex(ValueError, r"no single \[options\] section"):
                fixtures.test_image_pin.render(template, ["omarchy"])


class DeviceTreeCoverageTest(unittest.TestCase):
    """Device trees are per board: the trust policy names one for every Mac the
    catalogs may offer (every board qualified for a channel in
    scripts/supported-models.json) and none beyond them. A board joins both
    together, so the image can never admit a Mac its kernel cannot describe, or
    carry a tree no catalog offers. A rung's own bucket holds the trees of the
    boards that have qualified that far and no further, which the tighter
    channels never offer."""

    def test_every_supported_mac_has_exactly_one_policy_device_tree(self):
        macs = json.loads(
            (fixtures.ROOT.parent / "scripts/supported-models.json").read_text()
        )["macs"]

        def at(*levels):
            return {
                identifier.removeprefix("apple,")
                for identifier, record in macs.items()
                if record.get("qualified") in levels
            }

        boards = at("edge", "rc", "stable")
        trees = {}
        for key, level in (("device_trees", "stable"), ("rc_device_trees", "rc"), ("edge_device_trees", "edge")):
            bucket = set()
            for tree in fixtures.POLICY.get(key, []):
                found = re.fullmatch(r"t([0-9a-f]{4})-([jk][0-9]+[a-z]*)", tree)
                self.assertIsNotNone(found, f"{tree} is not t<chip>-<board>")
                self.assertNotIn(found[2], trees, f"{found[2]} has two device trees")
                trees[found[2]] = tree
                bucket.add(found[2])
            self.assertEqual(sorted(bucket - at(level)), [], f"{key} holds a tree for a Mac not qualified for {level}")
            self.assertEqual(sorted(at(level) - bucket), [], f"{key} lacks a tree for a Mac qualified for {level}")
        self.assertEqual(sorted(set(trees) - boards), [], "device trees for Macs no catalog offers")
        self.assertEqual(sorted(boards - set(trees)), [], "supported Macs without a device tree")

if __name__ == "__main__":
    unittest.main()
