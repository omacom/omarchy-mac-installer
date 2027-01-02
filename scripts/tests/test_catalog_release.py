#!/usr/bin/env python3
"""The Mac catalog release: build, evidence gate, CI signing, hosts, dry run,
and promotion to rc and stable.

Driven through scripts/catalog_release.py's command line, as the workflow
runs it, with a throwaway Ed25519 key. Signing needs OpenSSL 3; on a Mac the
signatures are also checked with catalog-signing.swift verify.
"""
from __future__ import annotations

import base64
import contextlib
import datetime
import hashlib
import importlib.util
import io
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
import urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "catalog_release.py"
SIGNING_TOOL = ROOT / "scripts" / "catalog-signing.swift"
WORKFLOWS = ROOT / ".github" / "workflows"
WORKFLOW = WORKFLOWS / "mac-catalog.yml"
SIGN_WORKFLOW = WORKFLOWS / "mac-catalog-sign.yml"
PROMOTE_WORKFLOW = WORKFLOWS / "mac-promote.yml"
FIXTURE = ROOT / "Tests" / "OmarchyAppleInstallerTrustCoreTests" / "Fixtures" / "ci-signed-catalog"

spec = importlib.util.spec_from_file_location("catalog_release", SCRIPT)
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)

try:
    OPENSSL = release.find_openssl()
except release.Refusal:
    OPENSSL = None
if OPENSSL is None and os.environ.get("CI"):
    raise SystemExit("CI must provide OpenSSL 3 for the catalog signing tests")

NOW = "2026-10-14T00:00:00Z"
SEQUENCE = int(datetime.datetime(2026, 10, 14, tzinfo=datetime.timezone.utc).timestamp())
REVISION = "1" * 40


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def release_base(tag: str) -> str:
    return f"https://github.com/{release.stopgap_repo()}/releases/download/{tag}"


def artifact(tag: str, name: str, data: bytes) -> dict:
    return {"url": f"{release_base(tag)}/{name}", "fileName": name, "sizeBytes": len(data), "sha256": sha(data)}


PAYLOAD_PARTS = [b"payload-part-zero" * 50, b"payload-part-one" * 40]
PAYLOAD = b"".join(PAYLOAD_PARTS)
# The image name: lane, date, package set id and image id (the payload's sha256).
IMAGE = f"omarchy-mac-edge-2026.10.14-0123456789ab-{sha(PAYLOAD)[:12]}"
# An image named before image ids were added: its release and the catalog pinning it are live.
LEGACY_IMAGE = "omarchy-mac-edge-2026.10.14-0123456789ab"
# An rc-lane image (mac-image-check name rc): its release tag, Mac revision, date and package set id.
RC_IMAGE = "omarchy-mac-4.5.0-rc2-r1-2026.10.28-0123456789ab"
# The zips mac-image.yml stages: each lane's, named for the date its inputs were resolved.
RC_ZIP = "omarchy-2026.10.28-aarch64-apple-silicon-mac-rc-os-package.zip"
STABLE_IMAGE = "omarchy-mac-4.5.0-r1-2026.10.28-0123456789ab"
FINAL_ON_RC_IMAGE = "omarchy-mac-4.5.0-rc-r1-2026.10.28-0123456789ab"
STABLE_ZIP = "omarchy-2026.10.28-aarch64-apple-silicon-mac-stable-os-package.zip"
EDGE_ZIP = "omarchy-2026.10.28-aarch64-apple-silicon-mac-edge-os-package.zip"
ENGINE = b"engine-tarball" * 30
METADATA = b'{"os_list": []}\n'
ZIP = f"{IMAGE}.zip"


def payload_document() -> dict:
    document = artifact(IMAGE, ZIP, PAYLOAD)
    document["parts"] = [
        artifact(IMAGE, f"{ZIP}.part{index:02d}", part) for index, part in enumerate(PAYLOAD_PARTS)
    ]
    return document


def engine_document() -> dict:
    return dict(
        artifact("engine-v0.9.2-omarchy.28", "installer-v0.9.2-omarchy.28.tar.gz", ENGINE),
        version="v0.9.2-omarchy.28",
        downstreamRevision=REVISION,
    )


def installer_document() -> dict:
    # At least 2.5.0: edge offers M3 Ultra, M5, and M6 Macs, whose app_minimum is that.
    return {"minimumVersion": "2.5.0", "latestVersion": "2.5.0",
            "downloadURL": f"{release_base('app-v2.5.0')}/Omarchy-Installer.dmg"}


def evidence_document(image_sha256: str = sha(PAYLOAD)) -> dict:
    return {
        "image_sha256": image_sha256,
        "result": "pass",
        "scenarios": [
            {"name": "first-boot", "result": "pass"},
            {"name": "conversion", "result": "pass"},
            {"name": "second-boot", "result": "pass"},
        ],
        "harness_commit": "2" * 40,
        "runner": "namespace linux-on-apple arm64",
        "run_url": "https://github.com/example/acceptance/actions/runs/1",
    }


def generate_key(directory: Path) -> tuple[str, Path]:
    """A throwaway key: its base64 seed and its trust-root file."""
    der = subprocess.run(
        [OPENSSL, "genpkey", "-algorithm", "ed25519", "-outform", "DER"], capture_output=True, check=True
    ).stdout
    seed = der[-32:]
    trust_root = directory / "trust-root.ed25519.pub"
    trust_root.write_bytes(release.openssl_public_key(OPENSSL, seed))
    return base64.b64encode(seed).decode(), trust_root


class ReleaseTestCase(unittest.TestCase):
    """A throwaway key, host tools that record and fail, and the CLI."""

    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp(prefix="omarchy-catalog-release-"))
        self.addCleanup(shutil.rmtree, self.directory)
        self.key, self.trust_root = generate_key(self.directory)
        self.bin = self.directory / "bin"
        self.bin.mkdir()
        self.calls = self.directory / "calls.log"
        self.calls.write_text("")
        # Anything that would reach a real host records itself and fails.
        for tool in ("gh", "curl", "aws", "wget"):
            shim = self.bin / tool
            shim.write_text(f'#!/bin/bash\nprintf "%s\\n" "{tool} $*" >>"{self.calls}"\nexit 97\n')
            shim.chmod(0o755)
        self.environment = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}", OMARCHY_OPENSSL=OPENSSL)
        self.environment.pop("CATALOG_SIGNING_KEY", None)
        self.environment.pop("GITHUB_REPOSITORY", None)

    def write(self, name: str, document: object) -> Path:
        path = self.directory / name
        path.write_text(json.dumps(document))
        return path

    def run_tool(self, *arguments: str, environment: dict | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(SCRIPT), *arguments],
            capture_output=True, text=True, env=environment or self.environment,
        )

    def prepare(self, evidence: object = "default", payload: dict | None = None, out: str = "out",
                *extra: str) -> subprocess.CompletedProcess:
        arguments = [
            "prepare", "--channel", "edge", "--image", IMAGE,
            "--payload", str(self.write("payload.json", payload or payload_document())),
            "--engine", str(self.write("engine.json", engine_document())),
            "--installer-data", str(self.write("metadata.json", artifact(IMAGE, "installer_data.json", METADATA))),
            "--installer", str(self.write("installer.json", installer_document())),
            "--now", NOW, "--out", str(self.directory / out), *extra,
        ]
        if evidence is not None:
            document = evidence_document() if evidence == "default" else evidence
            arguments += ["--evidence", str(self.write("evidence.json", document))]
        return self.run_tool(*arguments)

    def sign(self, catalog: Path, key: str | None = None, trust_root: Path | None = None,
             out: str = "signed") -> subprocess.CompletedProcess:
        environment = dict(self.environment, CATALOG_SIGNING_KEY=self.key if key is None else key)
        return self.run_tool(
            "sign", "--key-env", "CATALOG_SIGNING_KEY", "--catalog", str(catalog),
            "--trust-root", str(trust_root or self.trust_root), "--out", str(self.directory / out),
            environment=environment,
        )

    def assert_refused(self, result: subprocess.CompletedProcess, reason: str) -> None:
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("refused", result.stderr)
        self.assertIn(reason, result.stderr)

    def built_catalog(self) -> Path:
        result = self.prepare()
        self.assertEqual(result.returncode, 0, result.stderr)
        return self.directory / "out" / "catalog-edge.json"

    def signed_at(self, now: str, out: str) -> Path:
        result = self.prepare("default", None, out, "--now", now)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.sign(self.directory / out / "catalog-edge.json", out=f"{out}-signed").returncode, 0)
        return self.directory / f"{out}-signed" / "catalog-edge.signed.json"


@unittest.skipIf(OPENSSL is None, "OpenSSL 3 is required")
class CatalogReleaseTests(ReleaseTestCase):
    # ── build, sign, verify ──────────────────────────────────────────────────

    def test_round_trip_enables_every_mac_and_pins_the_digests(self) -> None:
        catalog_path = self.built_catalog()
        catalog = json.loads(catalog_path.read_text())
        offered = release.supported_models.boards_for("edge")
        notes = release.supported_models.notes()
        self.assertEqual([model["deviceIdentifier"] for model in catalog["models"]], offered)
        self.assertEqual(catalog["channel"], "edge")
        self.assertEqual(catalog["schemaVersion"], 4)
        self.assertEqual(catalog["sequence"], SEQUENCE)
        self.assertNotIn("expiresAt", catalog)
        for model in catalog["models"]:
            self.assertEqual(model["status"], "enabled")
            self.assertEqual(model["payloadDigest"], f"sha256:{sha(PAYLOAD)}")
            self.assertEqual(model["engineDigest"], f"sha256:{sha(ENGINE)}")
            self.assertEqual(model["metadataDigest"], f"sha256:{sha(METADATA)}")
            self.assertEqual(model["evidenceRevision"], IMAGE)
            self.assertEqual(
                [part["sha256"] for part in model["payloadArtifact"]["parts"]],
                [f"sha256:{sha(part)}" for part in PAYLOAD_PARTS],
            )
            self.assertEqual(model.get("previewNote"), notes.get(model["deviceIdentifier"]))

        signed = self.sign(catalog_path)
        self.assertEqual(signed.returncode, 0, signed.stderr)
        self.assertNotIn(self.key, signed.stdout + signed.stderr)
        envelope = self.directory / "signed" / "catalog-edge.signed.json"
        verified = self.run_tool("verify-envelope", "--envelope", str(envelope), "--trust-root", str(self.trust_root),
                                 "--expect-sha256", sha(catalog_path.read_bytes()))
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertIn("catalog_signature=passed", verified.stdout)
        document = json.loads(envelope.read_text())
        self.assertEqual(set(document), {"schema_version", "catalog", "signature"})
        self.assertEqual(base64.b64decode(document["catalog"]), catalog_path.read_bytes())
        self.assertEqual(self.calls.read_text(), "")

        if platform.system() == "Darwin" and shutil.which("xcrun"):
            signature = self.directory / "signed" / "catalog-edge.json.sig"
            swift = subprocess.run(
                ["xcrun", "swift", str(SIGNING_TOOL), "verify", str(self.trust_root), str(catalog_path),
                 str(signature)], capture_output=True, text=True,
            )
            self.assertEqual(swift.stdout.strip(), "catalog_signature=passed", swift.stderr)

    def test_a_tampered_envelope_does_not_verify(self) -> None:
        self.assertEqual(self.sign(self.built_catalog()).returncode, 0)
        envelope = self.directory / "signed" / "catalog-edge.signed.json"
        document = json.loads(envelope.read_text())
        catalog = base64.b64decode(document["catalog"]).replace(b'"enabled"', b'"disabled"', 1)
        document["catalog"] = base64.b64encode(catalog).decode()
        envelope.write_text(json.dumps(document))
        result = self.run_tool("verify-envelope", "--envelope", str(envelope), "--trust-root", str(self.trust_root))
        self.assert_refused(result, "does not verify")

    def test_the_app_fixture_verifies_and_covers_every_mac(self) -> None:
        trust_root = (FIXTURE / "trust-root.ed25519.pub").read_bytes()
        document = release.verify_envelope((FIXTURE / "catalog-edge.signed.json").read_bytes(), trust_root, OPENSSL)
        self.assertEqual(release.supported_models.catalog_errors(document), [])

    # ── the evidence gate ────────────────────────────────────────────────────

    def test_refuses_without_evidence(self) -> None:
        self.assert_refused(self.prepare(evidence=None), "no VM evidence record")
        self.assertFalse((self.directory / "out").exists())

    def test_refuses_failed_evidence(self) -> None:
        self.assert_refused(self.prepare(evidence=dict(evidence_document(), result="fail")), "did not pass")

    def test_refuses_evidence_for_another_image(self) -> None:
        self.assert_refused(self.prepare(evidence=evidence_document("f" * 64)), "not " + sha(PAYLOAD))

    def test_refuses_evidence_missing_a_required_scenario(self) -> None:
        evidence = evidence_document()
        evidence["scenarios"] = evidence["scenarios"][:2]
        self.assert_refused(self.prepare(evidence=evidence), "no passing second-boot")

    def test_refuses_a_pass_with_a_failed_scenario(self) -> None:
        evidence = evidence_document()
        evidence["scenarios"].append({"name": "update", "result": "fail"})
        self.assert_refused(self.prepare(evidence=evidence), "scenarios failed: update")

    def test_refuses_malformed_evidence(self) -> None:
        self.assert_refused(self.prepare(evidence=dict(evidence_document(), harness_commit="main")), "harness_commit")
        self.assert_refused(self.prepare(evidence=["pass"]), "JSON object")
        missing = evidence_document()
        del missing["run_url"]
        self.assert_refused(self.prepare(evidence=missing), "no run_url")

    def test_the_signing_job_rechecks_the_evidence(self) -> None:
        catalog = self.built_catalog()
        ok = self.run_tool("check-evidence", "--catalog", str(catalog),
                           "--evidence", str(self.write("e.json", evidence_document())))
        self.assertEqual(ok.returncode, 0, ok.stderr)
        other = self.run_tool("check-evidence", "--catalog", str(catalog),
                              "--evidence", str(self.write("e.json", evidence_document("e" * 64))))
        self.assert_refused(other, "not " + sha(PAYLOAD))
        self.assert_refused(self.run_tool("check-evidence", "--catalog", str(catalog)), "no VM evidence")
        renamed = self.directory / "catalog-stable.json"
        shutil.copyfile(catalog, renamed)
        self.assert_refused(self.run_tool("check-evidence", "--catalog", str(renamed),
                                          "--evidence", str(self.write("e.json", evidence_document()))),
                            "not built for the stable lane")
        renamed = self.directory / "catalog-beta.json"
        shutil.copyfile(catalog, renamed)
        self.assert_refused(self.run_tool("check-evidence", "--catalog", str(renamed),
                                          "--evidence", str(self.write("e.json", evidence_document()))),
                            "channel must be one of edge, rc, stable")

    # ── inputs ───────────────────────────────────────────────────────────────

    def test_refuses_artifacts_outside_the_release_locations(self) -> None:
        payload = payload_document()
        payload["parts"][0]["url"] = payload["parts"][0]["url"].replace("github.com", "example.com")
        self.assert_refused(self.prepare(payload=payload), "not under an allowed release location")
        payload = payload_document()
        payload["url"] = f"{release_base('catalog-edge')}/{ZIP}"
        self.assert_refused(self.prepare(payload=payload), "immutable release tag")
        payload = payload_document()
        payload["url"] = payload["url"] + "?x=1"
        self.assert_refused(self.prepare(payload=payload), "plain https URL")

    def test_refuses_inconsistent_parts(self) -> None:
        payload = payload_document()
        payload["sizeBytes"] += 1
        self.assert_refused(self.prepare(payload=payload), "parts sum to")
        payload = payload_document()
        payload["parts"][1]["fileName"] = "other.zip"
        self.assert_refused(self.prepare(payload=payload), "must end with its fileName")

    def test_refuses_another_channel_or_image_name(self) -> None:
        result = self.run_tool("prepare", "--channel", "beta", "--image", IMAGE, "--payload", "x",
                               "--engine", "x", "--installer-data", "x", "--installer", "x", "--out", str(self.directory / "o"))
        self.assert_refused(result, "channel must be one of edge, rc, stable")
        with self.assertRaisesRegex(release.Refusal, "image must be"):
            release.check_image_name("omarchy-mac-edge-latest", "edge")

    def test_image_names_with_and_without_an_image_id(self) -> None:
        self.assertEqual(release.check_image_name(IMAGE, "edge", sha(PAYLOAD)), IMAGE)
        self.assertEqual(release.check_image_name(LEGACY_IMAGE, "edge", sha(PAYLOAD)), LEGACY_IMAGE)
        with self.assertRaisesRegex(release.Refusal, "names image id"):
            release.check_image_name(IMAGE, "edge", "a" * 64)
        for name in (f"{IMAGE}-0123456789ab", f"{LEGACY_IMAGE}-0123456789AB", f"{LEGACY_IMAGE}-0123456789a",
                     f"{LEGACY_IMAGE}-", "omarchy-mac-edge-2026.10.14", f" {IMAGE}", 7):
            with self.subTest(name), self.assertRaisesRegex(release.Refusal, "image must be"):
                release.check_image_name(name, "edge")
        with self.assertRaisesRegex(release.Refusal, "not built for the rc lane"):
            release.check_image_name(IMAGE, "rc")

    def test_rc_takes_an_rc_lane_image_named_from_its_tag(self) -> None:
        self.assertEqual(release.check_image_name(RC_IMAGE, "rc", sha(PAYLOAD)), RC_IMAGE)
        with self.assertRaisesRegex(release.Refusal, "not built for the rc lane"):
            release.check_image_name(IMAGE, "rc", sha(PAYLOAD))
        with self.assertRaisesRegex(release.Refusal, "image must be"):
            release.check_image_name(RC_IMAGE, "edge", sha(PAYLOAD))
        for name in ("omarchy-mac-4.5.0-r1-2026.10.28-0123456789ab", "omarchy-mac-4.5.0-rc2-r0-2026.10.28-0123456789ab",
                     "omarchy-mac-v4.5.0-rc2-r1-2026.10.28-0123456789ab", f"{RC_IMAGE}-0123456789ab"):
            with self.subTest(name), self.assertRaisesRegex(release.Refusal, "not built for the rc lane"):
                release.check_image_name(name, "rc")

    def stable_inputs(self, image: str = STABLE_IMAGE, recorded: str | None = STABLE_IMAGE,
                      zip_name: str = STABLE_ZIP) -> tuple[dict, dict, dict]:
        payload = artifact(image, zip_name, PAYLOAD)
        metadata = artifact(image, "installer_data.json", METADATA)
        evidence = evidence_document()
        if recorded is not None:
            evidence["image"] = recorded
        return payload, metadata, evidence

    def build_stable(self, payload: dict, metadata: dict, evidence: object, image: str = STABLE_IMAGE) -> dict:
        now = datetime.datetime(2026, 10, 28, tzinfo=datetime.timezone.utc)
        return release.build_catalog("stable", image, payload, engine_document(), metadata, evidence,
                                     installer_document(), now)

    def test_stable_takes_a_stable_lane_image_named_from_its_final_tag(self) -> None:
        self.assertEqual(release.check_image_name(STABLE_IMAGE, "stable", sha(PAYLOAD)), STABLE_IMAGE)
        for name in (IMAGE, RC_IMAGE, "omarchy-mac-v4.5.0-r1-2026.10.28-0123456789ab",
                     "omarchy-mac-4.5.0-r0-2026.10.28-0123456789ab", f"{STABLE_IMAGE}-0123456789ab"):
            with self.subTest(name), self.assertRaisesRegex(release.Refusal, "not built for the stable lane"):
                release.check_image_name(name, "stable")
        with self.assertRaisesRegex(release.Refusal, "not built for the rc lane"):
            release.check_image_name(STABLE_IMAGE, "rc")

    def test_a_final_tag_built_on_rc_goes_to_catalog_rc_and_never_to_stable(self) -> None:
        self.assertEqual(release.check_image_name(FINAL_ON_RC_IMAGE, "rc", sha(PAYLOAD)), FINAL_ON_RC_IMAGE)
        with self.assertRaisesRegex(release.Refusal, "not built for the stable lane"):
            release.check_image_name(FINAL_ON_RC_IMAGE, "stable")
        with self.assertRaisesRegex(release.Refusal, "never promoted"):
            release.check_promotion_source({"models": [
                {"deviceIdentifier": "apple,j274", "status": "enabled", "evidenceRevision": FINAL_ON_RC_IMAGE}]})
        release.check_promotion_source({"models": [
            {"deviceIdentifier": "apple,j274", "status": "enabled", "evidenceRevision": RC_IMAGE},
            {"deviceIdentifier": "apple,j293", "status": "enabled", "evidenceRevision": STABLE_IMAGE}]})
        payload, metadata, evidence = self.stable_inputs(recorded=FINAL_ON_RC_IMAGE, zip_name=RC_ZIP)
        with self.assertRaisesRegex(release.Refusal, "not built for the stable lane"):
            self.build_stable(payload, metadata, evidence, image=FINAL_ON_RC_IMAGE)

    def test_a_catalog_stable_entry_takes_the_stable_image_that_passed_acceptance(self) -> None:
        catalog = self.build_stable(*self.stable_inputs())
        self.assertEqual({model["evidenceRevision"] for model in catalog["models"]}, {STABLE_IMAGE})
        self.assertEqual({model["payloadArtifact"]["fileName"] for model in catalog["models"]}, {STABLE_ZIP})

    def test_another_lanes_payload_or_evidence_under_a_stable_name_is_refused(self) -> None:
        with self.assertRaisesRegex(release.Refusal, f"is not {STABLE_IMAGE}'s stable zip"):
            self.build_stable(*self.stable_inputs(zip_name=RC_ZIP))
        with self.assertRaisesRegex(release.Refusal, f"the VM evidence is for {RC_IMAGE}, not {STABLE_IMAGE}"):
            self.build_stable(*self.stable_inputs(recorded=RC_IMAGE))
        with self.assertRaisesRegex(release.Refusal, "the VM evidence names no image"):
            self.build_stable(*self.stable_inputs(recorded=None))
        payload, metadata, evidence = self.stable_inputs()
        with self.assertRaisesRegex(release.Refusal, f"is not in {STABLE_IMAGE}'s release"):
            self.build_stable(artifact(RC_IMAGE, STABLE_ZIP, PAYLOAD), metadata, evidence)

    def test_the_signing_job_holds_catalog_stable_to_its_image_again(self) -> None:
        payload, metadata, evidence = self.stable_inputs()
        catalog = self.directory / "catalog-stable.json"
        catalog.write_bytes(release.catalog_bytes(self.build_stable(payload, metadata, evidence)))
        ok = self.run_tool("check-evidence", "--catalog", str(catalog), "--evidence", str(self.write("e.json", evidence)))
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assert_refused(self.run_tool("check-evidence", "--catalog", str(catalog),
                                          "--evidence", str(self.write("e.json", dict(evidence_document(), image=RC_IMAGE)))),
                            f"the VM evidence is for {RC_IMAGE}, not {STABLE_IMAGE}")

    def rc_inputs(self, image: str = RC_IMAGE, recorded: str | None = RC_IMAGE) -> tuple[dict, dict, dict]:
        """The rc image's upload, as mac-upload.py reports it (its lane's zip in its own release), and its
        VM evidence, which records the image it tested (RECORDED, none when None)."""
        payload = artifact(image, RC_ZIP, PAYLOAD)
        metadata = artifact(image, "installer_data.json", METADATA)
        evidence = evidence_document()
        if recorded is not None:
            evidence["image"] = recorded
        return payload, metadata, evidence

    def build_rc(self, payload: dict, metadata: dict, evidence: object, image: str = RC_IMAGE) -> dict:
        now = datetime.datetime(2026, 10, 28, tzinfo=datetime.timezone.utc)
        return release.build_catalog("rc", image, payload, engine_document(), metadata, evidence,
                                     installer_document(), now)

    def test_a_catalog_rc_entry_takes_the_rc_image_that_passed_acceptance(self) -> None:
        catalog = self.build_rc(*self.rc_inputs())
        self.assertEqual({model["evidenceRevision"] for model in catalog["models"]}, {RC_IMAGE})
        self.assertEqual({model["payloadDigest"] for model in catalog["models"]}, {f"sha256:{sha(PAYLOAD)}"})
        self.assertEqual({model["payloadArtifact"]["fileName"] for model in catalog["models"]}, {RC_ZIP})
        payload, metadata, _ = self.rc_inputs()
        for evidence, message in ((None, "no VM evidence record"),
                                  (dict(evidence_document("e" * 64), image=RC_IMAGE), "not " + sha(PAYLOAD)),
                                  (dict(evidence_document(), result="fail", image=RC_IMAGE), "did not pass")):
            with self.subTest(message), self.assertRaisesRegex(release.Refusal, message):
                self.build_rc(payload, metadata, evidence)

    def test_an_edge_payload_under_an_rc_name_is_refused(self) -> None:
        # An edge upload and its passing evidence, offered as catalog-rc under an invented rc name.
        with self.assertRaisesRegex(release.Refusal, "the VM evidence names no image"):
            self.build_rc(payload_document(), artifact(IMAGE, "installer_data.json", METADATA), evidence_document())
        with self.assertRaisesRegex(release.Refusal, f"the VM evidence is for {IMAGE}, not {RC_IMAGE}"):
            self.build_rc(payload_document(), artifact(IMAGE, "installer_data.json", METADATA),
                          dict(evidence_document(), image=IMAGE))
        # Even with evidence that names the rc image, an edge zip is not the rc image's.
        with self.assertRaisesRegex(release.Refusal, f"is not {RC_IMAGE}'s rc zip"):
            self.build_rc(artifact(RC_IMAGE, EDGE_ZIP, PAYLOAD), artifact(RC_IMAGE, "installer_data.json", METADATA),
                          dict(evidence_document(), image=RC_IMAGE))
        with self.assertRaisesRegex(release.Refusal, f"is not in {RC_IMAGE}'s release"):
            self.build_rc(artifact(IMAGE, RC_ZIP, PAYLOAD), artifact(RC_IMAGE, "installer_data.json", METADATA),
                          dict(evidence_document(), image=RC_IMAGE))

    def test_a_recorded_name_that_is_not_the_catalogs_is_refused(self) -> None:
        respin = RC_IMAGE.replace("-r1-", "-r2-")
        payload, metadata, evidence = self.rc_inputs(recorded=respin)
        with self.assertRaisesRegex(release.Refusal, f"the VM evidence is for {respin}, not {RC_IMAGE}"):
            self.build_rc(payload, metadata, evidence)
        # The rc zip of another day under this name.
        payload, metadata, evidence = self.rc_inputs()
        other_day = artifact(RC_IMAGE, RC_ZIP.replace("2026.10.28", "2026.10.27"), PAYLOAD)
        with self.assertRaisesRegex(release.Refusal, f"is not {RC_IMAGE}'s rc zip"):
            self.build_rc(other_day, metadata, evidence)
        # Its parts and installer data stay in its release too.
        payload, metadata, evidence = self.rc_inputs()
        with self.assertRaisesRegex(release.Refusal, f"is not in {RC_IMAGE}'s release"):
            self.build_rc(payload, artifact(IMAGE, "installer_data.json", METADATA), evidence)

    def test_the_signing_job_holds_catalog_rc_to_its_image_again(self) -> None:
        payload, metadata, evidence = self.rc_inputs()
        catalog = self.directory / "catalog-rc.json"
        catalog.write_bytes(release.catalog_bytes(self.build_rc(payload, metadata, evidence)))
        ok = self.run_tool("check-evidence", "--catalog", str(catalog), "--evidence", str(self.write("e.json", evidence)))
        self.assertEqual(ok.returncode, 0, ok.stderr)
        for other, message in ((evidence_document(), "the VM evidence names no image"),
                               (dict(evidence_document(), image=IMAGE), f"the VM evidence is for {IMAGE}, not {RC_IMAGE}")):
            with self.subTest(message):
                self.assert_refused(self.run_tool("check-evidence", "--catalog", str(catalog),
                                                  "--evidence", str(self.write("e.json", other))), message)

    def test_a_catalog_names_its_image_and_still_takes_an_older_name(self) -> None:
        now = datetime.datetime(2026, 10, 14, tzinfo=datetime.timezone.utc)
        metadata = artifact(IMAGE, "installer_data.json", METADATA)

        def build(image: str, payload: dict) -> dict:
            return release.build_catalog("edge", image, payload, engine_document(), metadata, evidence_document(),
                                         installer_document(), now)

        for image in (IMAGE, LEGACY_IMAGE):
            with self.subTest(image):
                catalog = build(image, payload_document())
                self.assertEqual({model["evidenceRevision"] for model in catalog["models"]}, {image})
        # Another build's payload (a builder fix on the same packages and day) is not this image.
        other = artifact(IMAGE, ZIP, b"a rebuilt payload")
        with self.assertRaisesRegex(release.Refusal, "names image id"):
            build(IMAGE, other)

    def test_only_a_noted_mac_carries_a_preview_note(self) -> None:
        note = "Untested: qualified on edge next"
        notes = release.supported_models.notes
        release.supported_models.notes = lambda *_: {"apple,j700": note}
        self.addCleanup(setattr, release.supported_models, "notes", notes)
        catalog = release.build_catalog(
            "edge", IMAGE, payload_document(), engine_document(),
            artifact(IMAGE, "installer_data.json", METADATA), evidence_document(), installer_document(),
            datetime.datetime(2026, 10, 14, tzinfo=datetime.timezone.utc))
        for model in catalog["models"]:
            with self.subTest(model["deviceIdentifier"]):
                self.assertEqual(model["status"], "enabled")
                if model["deviceIdentifier"] == "apple,j700":
                    self.assertEqual(model["previewNote"], note)
                else:
                    self.assertNotIn("previewNote", model)

    # ── signing ──────────────────────────────────────────────────────────────

    def test_refuses_a_key_that_is_not_the_trust_root(self) -> None:
        other = self.directory / "other"
        other.mkdir()
        other_key, _ = generate_key(other)
        self.assert_refused(self.sign(self.built_catalog(), key=other_key), "does not match the trust root")
        self.assertFalse((self.directory / "signed").exists())

    def test_refuses_a_malformed_or_missing_key(self) -> None:
        catalog = self.built_catalog()
        self.assert_refused(self.sign(catalog, key="not-a-key"), "is not base64")
        # 32 characters in the variable are base64 text, never a raw key.
        self.assert_refused(self.sign(catalog, key="A" * 32), "not a 32-byte")
        self.assert_refused(self.sign(catalog, key=base64.b64encode(b"short").decode()), "not a 32-byte")
        self.assert_refused(self.sign(catalog, key=""), "empty or unset")

    def test_the_key_file_form_signs_the_same_bytes(self) -> None:
        catalog = self.built_catalog()
        key_file = self.directory / "key.raw"
        key_file.write_bytes(base64.b64decode(self.key))
        result = self.run_tool("sign", "--key-file", str(key_file), "--catalog", str(catalog),
                               "--trust-root", str(self.trust_root), "--out", str(self.directory / "from-file"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.sign(catalog).returncode, 0)
        # Ed25519 is deterministic: one key, one catalog, one signature.
        self.assertEqual((self.directory / "from-file" / "catalog-edge.signed.json").read_bytes(),
                         (self.directory / "signed" / "catalog-edge.signed.json").read_bytes())

    # ── hosts and the dry run ────────────────────────────────────────────────

    def test_a_dry_run_touches_nothing_but_scratch(self) -> None:
        """The workflow's dry run: prepare, sign, publish to a scratch host."""
        scratch = self.directory / "scratch-host"
        result = self.prepare("default", None, "out", "--check-live", "--host", f"scratch:{scratch}",
                              "--trust-root", str(self.trust_root))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.sign(self.directory / "out" / "catalog-edge.json").returncode, 0)
        envelope = self.directory / "signed" / "catalog-edge.signed.json"
        published = self.run_tool("publish", "--channel", "edge", "--envelope", str(envelope),
                                  "--host", f"scratch:{scratch}", "--trust-root", str(self.trust_root))
        self.assertEqual(published.returncode, 0, published.stderr)
        self.assertEqual((scratch / "catalog-edge.signed.json").read_bytes(), envelope.read_bytes())
        self.assertEqual(self.calls.read_text(), "", "a dry run must not call any host tool")

    def test_publish_refuses_a_catalog_signed_for_another_channel(self) -> None:
        scratch = self.directory / "scratch-host"

        def publish(channel: str, envelope: Path) -> subprocess.CompletedProcess:
            return self.run_tool("publish", "--channel", channel, "--envelope", str(envelope),
                                 "--host", f"scratch:{scratch}", "--trust-root", str(self.trust_root))

        edge = self.signed_at(NOW, "edge")
        for channel in ("rc", "stable"):
            self.assert_refused(publish(channel, edge), f"signed for 'edge', not the {channel}")
        document = json.loads((self.directory / "edge" / "catalog-edge.json").read_text())
        # Renaming edge's catalog, dropping its channel or relabelling it does not get it signed for stable.
        unnamed = {key: value for key, value in document.items() if key != "channel"}
        for name, changed, expected in (
            ("renamed", document, "says it is for 'edge'"),
            ("unnamed", unnamed, "says it is for None"),
            ("relabelled", dict(document, channel="stable"), "apple,j604 has only qualified for edge"),
        ):
            catalog = self.directory / name / "catalog-stable.json"
            catalog.parent.mkdir()
            catalog.write_text(json.dumps(changed))
            self.assert_refused(self.sign(catalog, out=f"{name}-signed"), expected)
            self.assertFalse((self.directory / f"{name}-signed").exists(), "no signature is left behind")
        # An envelope signed elsewhere with an allowed label still names Macs stable does not offer.
        relabelled = self.directory / "by-hand.json"
        relabelled.write_text(json.dumps(dict(document, channel="stable")))
        signature = release.openssl_sign(OPENSSL, release.decode_private_key(self.key.encode(), "key", raw_allowed=False), relabelled)
        envelope = self.write("by-hand.signed.json", {
            "schema_version": 1,
            "catalog": base64.b64encode(relabelled.read_bytes()).decode(),
            "signature": base64.b64encode(signature).decode(),
        })
        self.assert_refused(publish("stable", envelope), "apple,j604 has only qualified for edge")
        # A signed subset omitting Macs stable offers is refused at publish time too.
        subset_doc = dict(
            document,
            channel="stable",
            models=[{k: v for k, v in model.items() if k != "previewNote"}
                    for model in document["models"] if model["deviceIdentifier"] == "apple,j274"],
        )
        subset = self.directory / "subset.json"
        subset.write_text(json.dumps(subset_doc))
        subset_sig = release.openssl_sign(OPENSSL, release.decode_private_key(self.key.encode(), "key", raw_allowed=False), subset)
        subset_envelope = self.write("subset.signed.json", {
            "schema_version": 1,
            "catalog": base64.b64encode(subset.read_bytes()).decode(),
            "signature": base64.b64encode(subset_sig).decode(),
        })
        self.assert_refused(publish("stable", subset_envelope), "every Mac qualified for stable must be enabled; missing")
        self.assertFalse(scratch.exists() and any(scratch.iterdir()))

    def test_a_catalog_that_repeats_a_key_is_refused_before_it_is_signed(self) -> None:
        text = self.built_catalog().read_text().rstrip()
        catalog = self.directory / "repeated" / "catalog-edge.json"
        catalog.parent.mkdir()
        catalog.write_text(text[:-1] + ', "models": []}')
        self.assert_refused(self.sign(catalog, out="repeated-signed"), "repeats a key")

    def test_an_envelope_that_repeats_a_key_does_not_decode(self) -> None:
        envelope = self.signed_at(NOW, "edge").read_text()
        with self.assertRaises(release.Refusal):
            release.decode_envelope(('{"catalog": "", ' + envelope[1:]).encode())

    def test_a_promotion_source_that_lists_a_mac_twice_is_refused(self) -> None:
        source = json.loads(self.built_catalog().read_text())
        source["models"].append(source["models"][0])
        with self.assertRaisesRegex(release.Refusal, "is listed twice"):
            release.promote_catalog(source, datetime.datetime(2026, 10, 15, tzinfo=datetime.timezone.utc), "rc")

    def test_publish_refuses_a_sequence_that_does_not_move_forward(self) -> None:
        scratch = self.directory / "scratch-host"

        def publish(envelope: Path) -> subprocess.CompletedProcess:
            return self.run_tool("publish", "--channel", "edge", "--envelope", str(envelope),
                                 "--host", f"scratch:{scratch}", "--trust-root", str(self.trust_root))

        newer = self.signed_at(NOW, "newer")
        older = self.signed_at("2026-10-13T00:00:00Z", "older")
        self.assertEqual(publish(newer).returncode, 0)
        self.assert_refused(publish(older), f"does not follow the published {SEQUENCE}")
        self.assertEqual((scratch / "catalog-edge.signed.json").read_bytes(), newer.read_bytes())
        (scratch / "catalog-edge.signed.json").write_text("{}")
        self.assert_refused(publish(newer), "does not verify")

    def test_build_bound_sequence_prevents_stalled_older_build_overtaking_newer_catalog(self) -> None:
        scratch = self.directory / "scratch-interleaved"
        # Newer build B (built at SEQUENCE) prepares and publishes first.
        res_b = self.prepare("default", None, "interleaved-newer", "--sequence", str(SEQUENCE))
        self.assertEqual(res_b.returncode, 0, res_b.stderr)
        newer_catalog = self.directory / "interleaved-newer" / "catalog-edge.json"
        self.assertEqual(json.loads(newer_catalog.read_text())["sequence"], SEQUENCE)
        sign_b = self.sign(newer_catalog, out="interleaved-newer-signed")
        self.assertEqual(sign_b.returncode, 0, sign_b.stderr)
        pub_b = self.publish_to(self.directory / "interleaved-newer-signed" / "catalog-edge.signed.json", scratch)
        self.assertEqual(pub_b.returncode, 0, pub_b.stderr)
        # Older build A (built 600 s earlier) finishes upload later (now = +1h),
        # yet its build-bound sequence is refused by both prepare --check-live and publish.
        older_seq = SEQUENCE - 600
        later_now = "2026-10-14T01:00:00Z"
        older_check = self.prepare(
            "default", None, "interleaved-older-live",
            "--now", later_now, "--sequence", str(older_seq),
            "--check-live", "--host", f"scratch:{scratch}", "--trust-root", str(self.trust_root),
        )
        self.assert_refused(older_check, f"sequence {older_seq} does not follow the published {SEQUENCE}")
        res_a = self.prepare(
            "default", None, "interleaved-older",
            "--now", later_now, "--sequence", str(older_seq),
        )
        self.assertEqual(res_a.returncode, 0, res_a.stderr)
        older_catalog = self.directory / "interleaved-older" / "catalog-edge.json"
        self.assertEqual(json.loads(older_catalog.read_text())["sequence"], older_seq)
        self.assertEqual(self.sign(older_catalog, out="interleaved-older-signed").returncode, 0)
        pub_a = self.publish_to(self.directory / "interleaved-older-signed" / "catalog-edge.signed.json", scratch)
        self.assert_refused(pub_a, f"sequence {older_seq} does not follow the published {SEQUENCE}")
        # Future or malformed --sequence values are refused.
        for bad, expected in ((str(SEQUENCE + 3600), "ahead of current UTC time"), ("0", "positive integer"), ("abc", "positive integer")):
            with self.subTest(bad=bad):
                res = self.prepare("default", None, f"bad-seq-{bad}", "--sequence", bad)
                self.assert_refused(res, expected)

    def publish_to(self, envelope: Path, *hosts: Path) -> subprocess.CompletedProcess:
        return self.run_tool("publish", "--channel", "edge", "--envelope", str(envelope),
                             "--host", ",".join(f"scratch:{host}" for host in hosts), "--trust-root", str(self.trust_root))

    def test_a_catalog_goes_to_every_host_in_order(self) -> None:
        base, mirror = self.directory / "base", self.directory / "mirror"
        envelope = self.signed_at(NOW, "both")
        result = self.publish_to(envelope, base, mirror)
        self.assertEqual(result.returncode, 0, result.stderr)
        for host in (base, mirror):
            self.assertEqual((host / "catalog-edge.signed.json").read_bytes(), envelope.read_bytes())
        published = [line for line in result.stdout.splitlines() if line.startswith("published=")]
        self.assertEqual(published, [f"published={base}/catalog-edge.signed.json", f"published={mirror}/catalog-edge.signed.json"])

    def test_every_host_is_checked_before_any_is_written(self) -> None:
        base, mirror = self.directory / "base", self.directory / "mirror"
        older, newer = self.signed_at("2026-10-13T00:00:00Z", "older"), self.signed_at(NOW, "newer")
        self.assertEqual(self.publish_to(newer, mirror).returncode, 0)
        self.assert_refused(self.publish_to(older, base, mirror), f"does not follow the published {SEQUENCE} at {mirror}")
        self.assertFalse((base / "catalog-edge.signed.json").exists(), "the base must not get ahead of a refused mirror")

    def test_a_host_already_serving_the_catalog_is_skipped_and_the_next_still_published(self) -> None:
        base, mirror = self.directory / "base", self.directory / "mirror"
        envelope = self.signed_at(NOW, "retry")
        self.assertEqual(self.publish_to(envelope, base).returncode, 0)
        result = self.publish_to(envelope, base, mirror)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"published={base}/catalog-edge.signed.json (already live)", result.stdout)
        self.assertEqual((mirror / "catalog-edge.signed.json").read_bytes(), envelope.read_bytes())

    def test_a_failed_first_host_writes_no_mirror(self) -> None:
        base, mirror = self.directory / "base", self.directory / "mirror"
        base.write_text("not a directory: the base host's write fails")
        result = self.publish_to(self.signed_at(NOW, "first-fails"), base, mirror)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((mirror / "catalog-edge.signed.json").exists(), "the mirror must never get ahead of the base")

    def test_a_failed_mirror_resumes_without_rewriting_the_base(self) -> None:
        base, mirror = self.directory / "base", self.directory / "mirror"
        envelope = self.signed_at(NOW, "mirror-fails")
        mirror.write_text("not a directory: the mirror's write fails")
        self.assertNotEqual(self.publish_to(envelope, base, mirror).returncode, 0)
        self.assertEqual((base / "catalog-edge.signed.json").read_bytes(), envelope.read_bytes())
        written = (base / "catalog-edge.signed.json").stat().st_mtime_ns
        mirror.unlink()
        result = self.publish_to(envelope, base, mirror)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"published={base}/catalog-edge.signed.json (already live)", result.stdout)
        self.assertEqual((base / "catalog-edge.signed.json").stat().st_mtime_ns, written)
        self.assertEqual((mirror / "catalog-edge.signed.json").read_bytes(), envelope.read_bytes())

    def test_a_host_list_names_each_host_once(self) -> None:
        for spec in ("github-release,github-release", "r2,", "", "s3"):
            with self.subTest(spec):
                with self.assertRaises(release.Refusal):
                    release.catalog_hosts(spec)

    def fake_github(self) -> Path:
        """A gh stand-in holding one repository's releases in a directory."""
        state = self.directory / "github"
        (state / "assets").mkdir(parents=True)
        gh = self.bin / "gh"
        gh.write_text(f"""#!{sys.executable}
import json, os, shutil, sys
from pathlib import Path
state = Path({str(state)!r})
arguments = sys.argv[1:]
with open({str(self.calls)!r}, "a") as log:
    log.write("gh " + " ".join(arguments) + "\\n")
release = state / "release.json"
def load():
    return json.loads(release.read_text())
def save(document):
    release.write_text(json.dumps(document))
if arguments[:1] == ["api"] and "/releases/tags/" in arguments[1]:
    if not release.exists():
        sys.stderr.write("gh: Not Found (HTTP 404)\\n")
        sys.exit(1)
    print(release.read_text())
elif arguments[:2] == ["release", "create"]:
    save({{"draft": False, "prerelease": True, "assets": []}})
elif arguments[:2] == ["release", "upload"]:
    if (state / "upload-fails").exists():
        sys.exit(1)
    source = Path(arguments[3])
    document = load()
    identifier = 1 + max([asset["id"] for asset in document["assets"]] + [0])
    document["assets"].append({{"id": identifier, "name": source.name}})
    shutil.copyfile(source, state / "assets" / source.name)
    save(document)
elif arguments[:3] == ["api", "-X", "PATCH"] and (state / "rename-fails").exists():
    sys.exit(1)
elif arguments[:3] in (["api", "-X", "DELETE"], ["api", "-X", "PATCH"]):
    identifier = int(arguments[3].rsplit("/", 1)[1])
    document = load()
    asset = next(asset for asset in document["assets"] if asset["id"] == identifier)
    if arguments[2] == "DELETE":
        document["assets"].remove(asset)
        (state / "assets" / asset["name"]).unlink()
    else:
        name = arguments[5].split("=", 1)[1]
        os.replace(state / "assets" / asset["name"], state / "assets" / name)
        asset["name"] = name
    save(document)
else:
    sys.exit(97)
""")
        return state

    def publish_to_fake_github(self, envelope: Path, state: Path, hosts: str = "github-release") -> tuple[int, str]:
        host = release.GitHubReleaseHost(release.stopgap_repo())
        served = state / "assets" / "catalog-edge.signed.json"

        def fake_open(url, timeout=60, headers=None):
            self.assertEqual(url, host.describe("edge"))
            if not served.exists():
                raise urllib.error.HTTPError(url, 404, "Not Found", {}, io.BytesIO())
            return contextlib.closing(io.BytesIO(served.read_bytes()))

        arguments = ["publish", "--channel", "edge", "--envelope", str(envelope), "--host", hosts,
                     "--trust-root", str(self.trust_root)]
        saved = release.open_url, dict(os.environ)
        release.open_url = fake_open
        os.environ.update(PATH=self.environment["PATH"], OMARCHY_OPENSSL=OPENSSL)
        os.environ.pop("GITHUB_REPOSITORY", None)
        try:
            output = io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                status = release.main(arguments)
            return status, output.getvalue()
        finally:
            release.open_url = saved[0]
            os.environ.clear()
            os.environ.update(saved[1])

    def test_the_github_release_host_swaps_the_catalog_in(self) -> None:
        state = self.fake_github()
        served = state / "assets" / "catalog-edge.signed.json"
        first = self.signed_at("2026-10-14T00:00:00Z", "first")
        status, output = self.publish_to_fake_github(first, state)
        self.assertEqual(status, 0, output)
        calls = self.calls.read_text().splitlines()
        self.assertTrue(any(c.startswith("gh release create catalog-edge") and "--prerelease --latest=false" in c
                            for c in calls), calls)
        self.assertFalse(any("--clobber" in c for c in calls))
        self.assertEqual(served.read_bytes(), first.read_bytes())

        # A retry of the same envelope is a no-op, not a sequence refusal.
        status, output = self.publish_to_fake_github(first, state)
        self.assertEqual(status, 0, output)
        self.assertIn("already live", output)

        # A failed upload leaves the published catalog in place.
        second = self.signed_at("2026-10-15T00:00:00Z", "second")
        (state / "upload-fails").touch()
        status, output = self.publish_to_fake_github(second, state)
        self.assertEqual(status, 1, output)
        self.assertEqual(served.read_bytes(), first.read_bytes())
        (state / "upload-fails").unlink()
        status, output = self.publish_to_fake_github(second, state)
        self.assertEqual(status, 0, output)
        self.assertEqual(served.read_bytes(), second.read_bytes())
        self.assertEqual(sorted(p.name for p in (state / "assets").iterdir()), ["catalog-edge.signed.json"])

    def test_a_failed_swap_blocks_every_later_publish(self) -> None:
        state = self.fake_github()
        saved_sleep = release.time.sleep
        release.time.sleep = lambda seconds: None
        try:
            self.assertEqual(self.publish_to_fake_github(self.signed_at("2026-10-14T00:00:00Z", "a"), state)[0], 0)
            newer = self.signed_at("2026-10-16T00:00:00Z", "c")
            (state / "rename-fails").touch()
            status, output = self.publish_to_fake_github(newer, state)
            self.assertEqual(status, 1, output)
            self.assertIn("rename it by hand", output)
            (state / "rename-fails").unlink()
            # The channel now serves nothing; an older envelope must not slip in.
            status, output = self.publish_to_fake_github(self.signed_at("2026-10-15T00:00:00Z", "b"), state)
            self.assertEqual(status, 1, output)
            self.assertIn("left catalog-edge.signed.json.next", output)
            self.assertEqual((state / "assets" / "catalog-edge.signed.json.next").read_bytes(), newer.read_bytes())
        finally:
            release.time.sleep = saved_sleep

    def test_a_staged_leftover_on_the_stopgap_holds_back_the_base_too(self) -> None:
        state = self.fake_github()
        base = self.directory / "base"
        saved_sleep = release.time.sleep
        release.time.sleep = lambda seconds: None
        try:
            self.assertEqual(self.publish_to_fake_github(self.signed_at("2026-10-14T00:00:00Z", "a"), state)[0], 0)
            (state / "rename-fails").touch()
            self.assertEqual(self.publish_to_fake_github(self.signed_at("2026-10-16T00:00:00Z", "c"), state)[0], 1)
            (state / "rename-fails").unlink()
            status, output = self.publish_to_fake_github(self.signed_at("2026-10-17T00:00:00Z", "d"), state,
                                                         f"scratch:{base},github-release")
            self.assertEqual(status, 1, output)
            self.assertIn("left catalog-edge.signed.json.next", output)
            self.assertFalse((base / "catalog-edge.signed.json").exists())
        finally:
            release.time.sleep = saved_sleep

    def test_a_draft_stopgap_release_holds_back_the_base_too(self) -> None:
        state = self.fake_github()
        base = self.directory / "base"
        (state / "release.json").write_text('{"draft": true, "prerelease": true, "assets": []}')
        status, output = self.publish_to_fake_github(self.signed_at(NOW, "draft-mirror"), state, f"scratch:{base},github-release")
        self.assertEqual(status, 1)
        self.assertIn("must be a published prerelease", output)
        self.assertFalse((base / "catalog-edge.signed.json").exists())

    def test_the_github_release_host_refuses_a_draft(self) -> None:
        state = self.fake_github()
        (state / "release.json").write_text('{"draft": true, "prerelease": true, "assets": []}')
        status, output = self.publish_to_fake_github(self.signed_at(NOW, "draft"), state)
        self.assertEqual(status, 1)
        self.assertIn("must be a published prerelease", output)

    def test_only_this_repository_releases_catalogs(self) -> None:
        environment = dict(self.environment, GITHUB_REPOSITORY="someone/fork")
        result = self.run_tool("publish", "--channel", "edge", "--envelope", "x", "--host", "scratch:/nonexistent",
                               environment=environment)
        self.assert_refused(result, "not someone/fork")

    # ── remote verification ──────────────────────────────────────────────────

    def test_remote_verification_checks_every_part_and_the_whole(self) -> None:
        served = {part["url"]: data for part, data in zip(payload_document()["parts"], PAYLOAD_PARTS)}
        saved = release.open_url
        release.open_url = lambda url, timeout=60: contextlib.closing(io.BytesIO(served[url]))
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                release.verify_remote_artifact(payload_document(), "payload")
            first = payload_document()["parts"][0]["url"]
            served[first] = served[first][:-1] + b"X"
            with self.assertRaisesRegex(release.Refusal, "not the pinned"):
                release.verify_remote_artifact(payload_document(), "payload")
            served[first] = PAYLOAD_PARTS[0] + b"extra"
            with self.assertRaisesRegex(release.Refusal, "more than its pinned"):
                release.verify_remote_artifact(payload_document(), "payload")
        finally:
            release.open_url = saved

    def test_remote_digest_resumes_a_stalled_read(self) -> None:
        data = bytes(range(256)) * 64
        requests = []

        class Stalling(io.BytesIO):
            status = 200

            def read(self, size=-1):
                if self.tell() >= 4096:
                    raise TimeoutError("stalled")
                return super().read(min(size, 1024))

        def serve(url, timeout=60, headers=None):
            requests.append(headers)
            if headers is None:
                return contextlib.closing(Stalling(data))
            body = io.BytesIO(data[int(headers["Range"][6:-1]):])
            body.status = 206
            return contextlib.closing(body)

        saved, sleep = release.open_url, release.time.sleep
        release.open_url, release.time.sleep = serve, lambda seconds: None
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                digest, size = release.remote_digest("https://example.test/p", len(data))
            self.assertEqual((digest, size), (hashlib.sha256(data).hexdigest(), len(data)))
            self.assertEqual(requests, [None, {"Range": "bytes=4096-"}])

            def ignore_range(url, timeout=60, headers=None):
                return contextlib.closing(Stalling(data))

            release.open_url = ignore_range
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaisesRegex(release.Refusal, "ignored a resume request"):
                    release.remote_digest("https://example.test/p", len(data))

            requests.clear()

            def close_early(url, timeout=60, headers=None):
                requests.append(headers)
                start = int(headers["Range"][6:-1]) if headers else 0
                body = io.BytesIO(data[start:] if headers else data[:3000])
                body.status = 206 if headers else 200
                return contextlib.closing(body)

            release.open_url = close_early
            with contextlib.redirect_stderr(io.StringIO()):
                digest, size = release.remote_digest("https://example.test/p", len(data))
            self.assertEqual((digest, size), (hashlib.sha256(data).hexdigest(), len(data)))
            self.assertEqual(requests, [None, {"Range": "bytes=3000-"}])

            class StallAfterEnd(io.BytesIO):
                status = 206

                def read(self, size=-1):
                    block = super().read(size)
                    if not block:
                        raise TimeoutError("stalled before the end of the body")
                    return block

            def always_stall(url, timeout=60, headers=None):
                start = int(headers["Range"][6:-1]) if headers else 0
                stop = len(data) if len(requests) + 1 >= release.REMOTE_READ_ATTEMPTS else start + 512
                requests.append(headers)
                body = StallAfterEnd(data[start:stop])
                body.status = 206 if headers else 200
                return contextlib.closing(body)

            requests.clear()
            release.open_url = always_stall
            with contextlib.redirect_stderr(io.StringIO()):
                digest, size = release.remote_digest("https://example.test/p", len(data))
            self.assertEqual((digest, size), (hashlib.sha256(data).hexdigest(), len(data)))
            self.assertEqual(len(requests), release.REMOTE_READ_ATTEMPTS)
        finally:
            release.open_url, release.time.sleep = saved, sleep

    def test_remote_verification_reads_the_app_against_its_sidecar(self) -> None:
        base = release.identity()["INSTALLER_CATALOG_BASE"]
        url = f"{base}/installer/2.4.0/App-2.4.0.dmg"
        dmg = b"notarized disk image"
        served = {url: dmg, f"{url}.sha256": f"{hashlib.sha256(dmg).hexdigest()}  App-2.4.0.dmg\n".encode()}

        def fake_open(requested, timeout=60, headers=None):
            if requested not in served:
                raise urllib.error.HTTPError(requested, 404, "Not Found", {}, io.BytesIO())
            return contextlib.closing(io.BytesIO(served[requested]))
        saved = release.open_url
        release.open_url = fake_open
        self.addCleanup(setattr, release, "open_url", saved)
        installer = {"minimumVersion": "2.4.0", "latestVersion": "2.4.0", "downloadURL": url}
        with contextlib.redirect_stdout(io.StringIO()):
            release.verify_remote_installer(installer)
        served[url] = b"tampered"
        with self.assertRaisesRegex(release.Refusal, "not its .sha256's"):
            release.verify_remote_installer(installer)
        served[f"{url}.sha256"] = b"%s  Other.dmg\n" % hashlib.sha256(dmg).hexdigest().encode()
        with self.assertRaisesRegex(release.Refusal, "does not read"):
            release.verify_remote_installer(installer)
        del served[f"{url}.sha256"]
        with self.assertRaisesRegex(release.Refusal, "answers HTTP 404; mirror the app first"):
            release.verify_remote_installer(installer)

    # ── the workflows ────────────────────────────────────────────────────────

    def test_the_key_is_read_in_one_approved_step_of_one_workflow(self) -> None:
        texts = {path.name: path.read_text() for path in sorted(WORKFLOWS.glob("*.y*ml"))}
        # The release pipeline only passes the key on to mac-catalog.yml by name
        # (test_release_pipeline.py checks it passes nothing else, to nothing else).
        self.assertEqual([name for name, text in texts.items() if "CATALOG_SIGNING_KEY }}" in text],
                         ["mac-catalog-sign.yml", "mac-release-pipeline.yml"])
        self.assertEqual([name for name, text in texts.items() if "environment: catalog-release" in text],
                         ["mac-catalog-sign.yml"])
        text = texts["mac-catalog-sign.yml"]
        self.assertEqual(text.count("secrets.CATALOG_SIGNING_KEY"), 1)
        self.assertEqual(text.count("environment: catalog-release"), 1)
        # The key and the R2 write key never share a job.
        publish_job = text.split("\n  publish:\n")[1]
        self.assertNotIn("CATALOG_SIGNING_KEY", publish_job)
        self.assertEqual(sorted({line.split("secrets.")[1].split()[0] for line in publish_job.splitlines() if "secrets." in line}),
                         ["R2_ACCESS_KEY_ID", "R2_ENDPOINT", "R2_SECRET_ACCESS_KEY"])
        self.assertIn("on:\n  workflow_call:\n", text)
        self.assertNotIn("workflow_dispatch", text)
        sign_job = text.split("\n  sign:\n")[1].split("\n  publish:\n")[0]
        self.assertIn("environment: catalog-release", sign_job)
        self.assertNotIn("R2_", sign_job)
        self.assertIn("secrets.CATALOG_SIGNING_KEY", sign_job)
        self.assertIn("contents: read", sign_job)
        self.assertIn("github.repository == 'omacom/omarchy-mac-installer'", sign_job)
        self.assertIn("github.ref == 'refs/heads/main'", sign_job)
        # Each gate runs only for its own channels, before the key is read.
        gate_step = sign_job.split("Check the catalog")[1].split("- name: Sign")[0]
        self.assertIn("evidence:edge | evidence:rc | evidence:stable)", gate_step)
        self.assertIn("promotion:rc | promotion:stable)", gate_step)
        publish_job = text.split("\n  publish:\n")[1]
        self.assertIn("needs.sign.result == 'success' && !inputs.dry-run", publish_job)
        self.assertNotIn("secrets.CATALOG_SIGNING_KEY", publish_job)

    def test_both_catalog_writers_sign_through_the_shared_job(self) -> None:
        for workflow, gate in ((WORKFLOW, "evidence"), (PROMOTE_WORKFLOW, "promotion")):
            text = workflow.read_text()
            self.assertNotIn("pull_request", text)
            self.assertNotIn("secrets.", text)
            release_job = text.split("\n  release:\n")[1]
            self.assertIn("uses: ./.github/workflows/mac-catalog-sign.yml", release_job)
            self.assertIn(f"gate: {gate}", release_job)
            self.assertIn("dry-run: ${{ inputs.dry-run }}", release_job)
            self.assertIn("secrets: inherit", release_job)

    def test_promotion_is_parked_behind_approval_and_an_explicit_input(self) -> None:
        text = PROMOTE_WORKFLOW.read_text()
        self.assertIn("PARKED", text.split("\non:\n")[0])
        triggers = text.split("\non:\n")[1].split("\npermissions:")[0]
        self.assertIn("  workflow_dispatch:\n", triggers)
        for trigger in ("push:", "schedule:", "workflow_call:", "repository_dispatch:", "pull_request"):
            self.assertNotIn(trigger, triggers)
        dry_run = triggers.split("      dry-run:\n")[1].split("\n      confirm:")[0]
        self.assertIn("default: true", dry_run)
        self.assertIn("default: ''", triggers.split("      confirm:\n")[1])
        approve = text.split("\n  approve:\n")[1].split("\n  release:\n")[0]
        self.assertIn("environment: promote", approve)
        self.assertIn('promote-$CHANNEL', approve)
        self.assertIn("needs: [prepare, approve]", text.split("\n  release:\n")[1])
        prepare = text.split("\n  prepare:\n")[1].split("\n  approve:\n")[0]
        self.assertIn("--real --confirm", prepare)
        self.assertIn("--verify-remote --check-live", prepare)


LOCKED_ENGINE = "sha256:" + json.loads((ROOT / "Engine" / "source-lock.json").read_text())["validation_artifact"]["sha256"]
HELD_ENGINE = "sha256:" + "5" * 64


@unittest.skipIf(OPENSSL is None, "OpenSSL 3 is required")
class EngineGateTests(ReleaseTestCase):
    """2.3.16 shipped while catalog-rc and catalog-stable still pinned engine
    20261022: the app installs with the catalog's engine, so rc and stable
    must pin Engine/source-lock.json's unless the owner allows another."""

    def catalog(self, channel: str, digest: object = LOCKED_ENGINE, image: str = IMAGE) -> Path:
        document = json.loads(self.built_catalog().read_text())
        for model in document["models"]:
            model["engineDigest"] = digest
            model["evidenceRevision"] = image
        offered = release.supported_models.boards_for(channel)
        document["channel"] = channel
        document["models"] = [
            model if channel == "edge" else release.without_note(model)
            for model in document["models"] if model["deviceIdentifier"] in offered
        ]
        return self.write(f"catalog-{channel}.json", document)

    def check(self, catalog: Path, allowed: str | None = None) -> subprocess.CompletedProcess:
        extra = ("--allow-engine-digest", allowed) if allowed is not None else ()
        return self.run_tool("check-engine", "--catalog", str(catalog), *extra)

    def test_rc_and_stable_take_the_locked_engine(self) -> None:
        for channel in ("rc", "stable"):
            with self.subTest(channel):
                result = self.check(self.catalog(channel))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f"engine_gate=lock channel={channel} engine={LOCKED_ENGINE}", result.stdout)

    def test_rc_and_stable_refuse_another_engine_without_the_owners_digest(self) -> None:
        for channel in ("rc", "stable"):
            with self.subTest(channel):
                result = self.check(self.catalog(channel, HELD_ENGINE))
                self.assert_refused(result, f"catalog-{channel} pins engine {HELD_ENGINE}, but Engine/source-lock.json pins {LOCKED_ENGINE}")
                self.assertIn(f"allow-engine-digest={HELD_ENGINE}", result.stderr)
                self.assert_refused(self.check(self.catalog(channel, HELD_ENGINE), ""), "regenerate the catalog")

    def test_the_owners_digest_admits_exactly_that_engine(self) -> None:
        result = self.check(self.catalog("rc", HELD_ENGINE), HELD_ENGINE)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"engine_gate=held channel=rc engine={HELD_ENGINE} lock={LOCKED_ENGINE}", result.stdout)
        self.assert_refused(self.check(self.catalog("stable", HELD_ENGINE), "sha256:" + "6" * 64),
                            f"pins engine {HELD_ENGINE}, not the allowed sha256:{'6' * 64}")
        # Naming the locked digest itself is redundant, not a hold.
        same = self.check(self.catalog("stable"), LOCKED_ENGINE)
        self.assertEqual(same.returncode, 0, same.stderr)
        self.assertIn("engine_gate=lock", same.stdout)
        self.assert_refused(self.check(self.catalog("stable"), HELD_ENGINE), "not the allowed")

    def test_a_malformed_allowed_digest_is_refused(self) -> None:
        for allowed in ("5" * 64, "sha256:" + "5" * 63, "sha256:" + "A" * 64, f" {HELD_ENGINE}", f"{HELD_ENGINE}\n"):
            with self.subTest(allowed):
                self.assert_refused(self.check(self.catalog("rc", HELD_ENGINE), allowed), "allow-engine-digest must be")

    def test_every_model_must_pin_one_well_formed_engine(self) -> None:
        for channel in ("edge", "rc"):
            document = json.loads(self.catalog(channel).read_text())
            mixed = json.loads(json.dumps(document))
            mixed["models"][0]["engineDigest"] = HELD_ENGINE
            missing = json.loads(json.dumps(document))
            del missing["models"][-1]["engineDigest"]
            for name, broken, reason in (
                ("mixed", mixed, "pin different engines"),
                ("missing", missing, "missing or malformed"),
                ("non-string", dict(document, models=[dict(m, engineDigest=[1]) for m in document["models"]]), "malformed"),
                ("bare hex", dict(document, models=[dict(m, engineDigest="5" * 64) for m in document["models"]]), "malformed"),
                ("no models", dict(document, models=[]), "lists no models"),
            ):
                with self.subTest(channel=channel, case=name):
                    self.assert_refused(self.check(self.write(f"catalog-{channel}.json", broken), HELD_ENGINE
                                                   if channel == "rc" else None), reason)

    def test_edge_is_exempt_and_takes_no_allowed_digest(self) -> None:
        result = self.check(self.catalog("edge", HELD_ENGINE))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"engine_gate=exempt channel=edge engine={HELD_ENGINE}", result.stdout)
        self.assert_refused(self.check(self.catalog("edge", HELD_ENGINE), HELD_ENGINE), "is for rc and stable")
        self.assert_refused(self.check(self.write("catalog-beta.json", {"models": []})), "channel must be one of")

    def test_an_unreadable_lock_refuses_even_with_an_allowed_digest(self) -> None:
        saved = release.SOURCE_LOCK
        lock = self.directory / "source-lock.json"
        try:
            release.SOURCE_LOCK = lock
            for text in (None, "{}", '{"validation_artifact": {"sha256": "short"}}', "not json"):
                if text is not None:
                    lock.write_text(text)
                with self.subTest(text), self.assertRaisesRegex(release.Refusal, "pins no readable"):
                    release.check_engine_pin("rc", {"models": [{"engineDigest": HELD_ENGINE}]}, HELD_ENGINE)
        finally:
            release.SOURCE_LOCK = saved

    def test_an_allowed_engine_never_waives_the_final_tag_refusal(self) -> None:
        # The held rc catalog's image is a final tag built on rc; promoting it to stable stays refused in
        # prepare and in the signing job's promotion gate, though the engine gate passes with its digest.
        source = self.catalog("rc", HELD_ENGINE, FINAL_ON_RC_IMAGE)
        self.assertEqual(self.sign(source, out="rc-signed").returncode, 0)
        envelope = self.directory / "rc-signed" / "catalog-rc.signed.json"
        host = self.directory / "scratch-host"
        published = self.run_tool("publish", "--channel", "rc", "--envelope", str(envelope),
                                  "--host", f"scratch:{host}", "--trust-root", str(self.trust_root))
        self.assertEqual(published.returncode, 0, published.stderr)
        self.assert_refused(self.run_tool("promote", "--channel", "stable", "--source", "rc", "--host", f"scratch:{host}",
                                          "--trust-root", str(self.trust_root), "--now", LATER,
                                          "--out", str(self.directory / "promoted")), "never promoted")
        document = json.loads(source.read_text())
        promoted = self.write("catalog-stable.json", dict(document, sequence=document["sequence"] + 1, issuedAt=LATER))
        engine = self.check(promoted, HELD_ENGINE)
        self.assertEqual(engine.returncode, 0, engine.stderr)
        self.assertIn("engine_gate=held channel=stable", engine.stdout)
        self.assert_refused(self.run_tool("check-promotion", "--channel", "stable", "--source-channel", "rc",
                                          "--catalog", str(promoted), "--source", str(envelope),
                                          "--trust-root", str(self.trust_root)), "never promoted")

    def test_every_signing_path_runs_the_engine_gate_before_approval_and_before_the_key(self) -> None:
        sign = SIGN_WORKFLOW.read_text()
        self.assertIn("      allow-engine-digest:\n", sign.split("\n    secrets:\n")[0])
        sign_job = sign.split("\n  sign:\n")[1].split("\n  publish:\n")[0]
        gate_step = sign_job.split("Check the catalog")[1].split("- name: Sign")[0]
        self.assertIn("ALLOW_ENGINE_DIGEST: ${{ inputs.allow-engine-digest }}", gate_step)
        self.assertGreater(gate_step.index("check-engine"), gate_step.index("esac"))
        self.assertIn('--allow-engine-digest "$ALLOW_ENGINE_DIGEST"', gate_step)
        self.assertIn("GITHUB_STEP_SUMMARY", gate_step)
        for workflow in (WORKFLOW, PROMOTE_WORKFLOW):
            with self.subTest(workflow.name):
                text = workflow.read_text()
                triggers = text.split("\non:\n")[1].split("\npermissions:")[0]
                expected = 2 if "workflow_call:" in triggers else 1
                self.assertEqual(triggers.count("      allow-engine-digest:\n"), expected)
                prepare = text.split("\n  prepare:\n")[1].split("\n  approve:\n")[0].split("\n  release:\n")[0]
                engine_step = prepare.split("- name: Check the engine")[1].split("- uses:")[0]
                self.assertIn('--allow-engine-digest "$ALLOW_ENGINE_DIGEST"', engine_step)
                self.assertIn("GITHUB_STEP_SUMMARY", engine_step)
                self.assertLess(prepare.index("- name: Check the engine"), prepare.index("name: catalog-unsigned"))
                release_job = text.split("\n  release:\n")[1]
                self.assertIn("allow-engine-digest: ${{ inputs.allow-engine-digest }}", release_job)


LATER = "2026-10-20T00:00:00Z"
LATEST = "2026-10-21T00:00:00Z"


class WithdrawalTests(unittest.TestCase):
    """Raising a board's qualification floor withdraws it from a channel. The
    next promotion drops it; nothing else about the catalog may move."""

    WITHDRAWN = "apple,j700"

    def setUp(self) -> None:
        self.real = release.supported_models.boards_for
        every = self.real("edge")
        self.kept = [identifier for identifier in every if identifier != self.WITHDRAWN]

        def floored(channel: str, *args, **kwargs) -> list[str]:
            # edge still offers the Neo; rc and stable no longer do.
            return list(every) if channel == "edge" else list(self.kept)

        release.supported_models.boards_for = floored
        self.addCleanup(setattr, release.supported_models, "boards_for", self.real)
        self.source = release.build_catalog(
            "edge", IMAGE, payload_document(), engine_document(),
            artifact(IMAGE, "installer_data.json", METADATA), evidence_document(),
            installer_document(),
            datetime.datetime(2026, 10, 14, tzinfo=datetime.timezone.utc))

    def promote(self, channel: str = "rc") -> dict:
        return release.promote_catalog(
            self.source,
            datetime.datetime(2026, 10, 15, tzinfo=datetime.timezone.utc),
            channel,
        )

    def identifiers(self, catalog: dict) -> list[str]:
        return [model["deviceIdentifier"] for model in catalog["models"]]

    def test_the_source_still_carries_the_withdrawn_mac(self) -> None:
        self.assertIn(self.WITHDRAWN, self.identifiers(self.source))
        self.assertEqual(self.source["channel"], "edge")

    def test_promotion_drops_exactly_the_withdrawn_mac(self) -> None:
        promoted = self.promote()
        self.assertEqual(self.identifiers(promoted), self.kept)
        self.assertNotIn(self.WITHDRAWN, self.identifiers(promoted))
        self.assertEqual(promoted["channel"], "rc")

    def test_every_surviving_mac_keeps_the_sources_pins_byte_for_byte(self) -> None:
        promoted = self.promote()
        before = {model["deviceIdentifier"]: model for model in self.source["models"]}
        for model in promoted["models"]:
            self.assertNotIn("previewNote", model)
            pins = release.without_note(before[model["deviceIdentifier"]])
            self.assertEqual(model, pins, model["deviceIdentifier"])
        for key, value in self.source.items():
            if key not in ("sequence", "issuedAt", "channel", "models"):
                self.assertEqual(promoted[key], value, key)

    def test_a_mac_that_moved_on_since_edge_was_signed_loses_its_note(self) -> None:
        self.source["models"][0]["previewNote"] = "signed while it was edge only"
        promoted = self.promote()
        self.assertNotIn("previewNote", promoted["models"][0])
        promoted["models"][0]["previewNote"] = "kept"
        with self.assertRaisesRegex(release.Refusal, "rc never shows"):
            release.check_same_pins(self.source, promoted, "rc")

    def test_an_edge_catalog_signed_before_edge_gained_a_mac_still_promotes(self) -> None:
        self.source["models"] = [
            model for model in self.source["models"] if model["deviceIdentifier"] != self.WITHDRAWN
        ]
        self.assertEqual(self.identifiers(self.promote()), self.kept)

    def test_a_source_signed_for_another_channel_is_refused(self) -> None:
        self.source["channel"] = "rc"
        with self.assertRaisesRegex(release.Refusal, "the edge catalog is signed for 'rc'"):
            release.promote_catalog(
                self.source, datetime.datetime(2026, 10, 15, tzinfo=datetime.timezone.utc), "stable",
                source_channel="edge")

    def test_promoting_on_to_stable_keeps_the_withdrawal(self) -> None:
        self.assertEqual(self.identifiers(self.promote("stable")), self.kept)

    def test_keeping_the_withdrawn_mac_is_refused(self) -> None:
        promoted = self.promote()
        promoted["models"] = list(self.source["models"])
        with self.assertRaisesRegex(release.Refusal, "rc has not qualified: apple,j700"):
            release.check_same_pins(self.source, promoted, "rc")

    def test_a_promotion_cannot_add_a_mac_the_source_lacks(self) -> None:
        promoted = self.promote()
        extra = dict(promoted["models"][0], deviceIdentifier="apple,j833ct")
        promoted["models"] = promoted["models"] + [extra]
        with self.assertRaisesRegex(release.Refusal, "cannot add a Mac the source does not carry"):
            release.check_same_pins(self.source, promoted, "rc")

    def test_withdrawing_the_last_mac_is_refused_rather_than_published_empty(self) -> None:
        release.supported_models.boards_for = lambda channel, *a, **k: (
            list(self.real("edge")) if channel == "edge" else []
        )
        with self.assertRaisesRegex(release.Refusal, "would offer no Mac at all"):
            self.promote()

    def test_a_withdrawn_mac_is_reported_so_a_real_run_is_never_silent(self) -> None:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.promote()
        self.assertIn(f"promotion_dropped={self.WITHDRAWN}", stderr.getvalue())


@unittest.skipIf(OPENSSL is None, "OpenSSL 3 is required")
class ChannelReportTests(ReleaseTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.catalog = json.loads(self.built_catalog().read_text())
        models = {model["deviceIdentifier"]: model for model in self.catalog["models"]}
        self.mac = models["apple,j316c"]
        self.other = models["apple,j274"]
        self.envelope("edge", [self.mac, self.other], schema=5)
        self.envelope("rc", [self.other])
        self.envelope("stable", [dict(self.mac, engineVersion="v0.9.2-omarchy.27")])

    def envelope(self, channel: str, models: list[dict], schema: int = 4) -> Path:
        document = dict(self.catalog, channel=channel, schemaVersion=schema, models=models)
        return self.write_envelope(channel, document)

    def write_envelope(self, channel: str, document: dict) -> Path:
        path = self.write("catalog.json", document)
        signature = release.openssl_sign(OPENSSL, base64.b64decode(self.key), path)
        return self.write(f"catalog-{channel}.signed.json", {
            "schema_version": 1,
            "catalog": base64.b64encode(path.read_bytes()).decode(),
            "signature": base64.b64encode(signature).decode(),
        })

    def show(self, *args: str) -> subprocess.CompletedProcess:
        return self.run_tool("show-channels", "--host", f"scratch:{self.directory}",
                             "--trust-root", str(self.trust_root), *args)

    def test_reports_the_signed_versions_and_the_image_offered_to_one_mac(self) -> None:
        result = self.show()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            "edge app 2.5.0 engine v0.9.2-omarchy.28",
            "rc app 2.5.0 engine v0.9.2-omarchy.28",
            "stable app 2.5.0 engine v0.9.2-omarchy.27",
        ])
        board = self.show("--board", "apple,j316c")
        self.assertEqual(board.returncode, 0, board.stderr)
        payload = f"image {IMAGE} payload sha256:{sha(PAYLOAD)}"
        self.assertEqual(board.stdout.splitlines(), [
            f"edge apple,j316c app 2.5.0 engine v0.9.2-omarchy.28 {payload}",
            "rc apple,j316c not listed",
            f"stable apple,j316c app 2.5.0 engine v0.9.2-omarchy.27 {payload}",
        ])
        self.assertEqual(self.calls.read_text(), "")
        self.assert_refused(self.show("--board", "M1 Max"), "apple,<board>")

    def test_an_empty_signed_channel_is_distinct_from_a_missing_catalog(self) -> None:
        self.envelope("stable", [])
        result = self.show()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines()[-1], "stable no Mac release")

    def test_the_empty_catalog_writer_omits_the_channel_name(self) -> None:
        path = self.directory / "empty.json"
        subprocess.run([str(release.PUBLISH_CHANNELS), "empty-catalog", "--output", str(path)],
                       check=True, capture_output=True)
        empty = json.loads(path.read_text())
        self.assertNotIn("channel", empty)
        self.write_envelope("stable", empty)
        for args, expected in (
            ([], "stable [no signed channel] no Mac release"),
            (["--board", "apple,j316c"], "stable [no signed channel] apple,j316c not listed"),
        ):
            result = self.show(*args)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.splitlines()[-1], expected)

    def test_a_populated_schema_four_catalog_can_also_omit_its_channel(self) -> None:
        legacy = dict(self.catalog, models=[self.mac])
        del legacy["channel"]
        self.write_envelope("stable", legacy)
        for args, prefix in (
            ([], "stable [no signed channel] app 2.5.0 engine"),
            (["--board", "apple,j316c"], "stable [no signed channel] apple,j316c app 2.5.0 engine"),
        ):
            result = self.show(*args)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(result.stdout.splitlines()[-1].startswith(prefix), result.stdout)

    def test_a_wrong_or_null_channel_and_a_missing_schema_five_channel_are_refused(self) -> None:
        for models in ([], [self.mac]):
            catalog = dict(self.catalog, models=models)
            del catalog["channel"]
            for change in ({"channel": "rc"}, {"channel": None}, {"schemaVersion": 5},
                           {"schemaVersion": 5, "channel": "edge"}):
                with self.subTest(empty=not models, change=change):
                    self.write_envelope("stable", dict(catalog, **change))
                    result = self.show()
                    self.assert_refused(result, "catalog-stable")
                    self.assertEqual(result.stdout, "")

    def test_a_malformed_empty_catalog_never_looks_like_an_unreleased_channel(self) -> None:
        empty = dict(self.catalog, channel="stable", models=[], issuedAt=NOW, expiresAt=LATER)
        self.write_envelope("stable", empty)
        self.assertEqual(self.show().returncode, 0)
        for field, value in (("issuedAt", None), ("issuedAt", "2026-02-30T00:00:00Z"),
                             ("expiresAt", "bad"), ("expiresAt", NOW), ("expiresAt", "2026-01-01T00:00:00Z")):
            with self.subTest(field=field, value=value):
                changed = dict(empty)
                if value is None:
                    del changed[field]
                else:
                    changed[field] = value
                self.write_envelope("stable", changed)
                result = self.show()
                self.assert_refused(result, field)
                self.assertEqual(result.stdout, "")

    def test_r2_compares_the_public_urls_without_publishing_credentials(self) -> None:
        base = release.identity()["INSTALLER_CATALOG_BASE"]
        urls = [f"{base}/catalog-{channel}.signed.json" for channel in release.CHANNELS]
        opened = []

        def read(url, timeout, headers):
            opened.append((url, headers))
            return io.BytesIO((self.directory / url.rsplit("/", 1)[-1]).read_bytes())

        output = io.StringIO()
        public = {key: value for key, value in self.environment.items() if not key.startswith("R2_")}
        with unittest.mock.patch.dict(os.environ, public, clear=True), \
                unittest.mock.patch.object(release, "open_url", read), contextlib.redirect_stdout(output):
            self.assertEqual(release.main(["show-channels", "--host", "r2", "--trust-root", str(self.trust_root)]), 0)
        self.assertEqual(opened, [(url, release.NO_CACHE) for url in urls])
        self.assertEqual(output.getvalue(), self.show().stdout)

    def test_never_prints_a_partial_comparison(self) -> None:
        stable = self.directory / "catalog-stable.signed.json"
        stable.unlink()
        self.assert_refused(self.show(), "no stable catalog")
        stable.write_bytes((self.directory / "catalog-rc.signed.json").read_bytes())
        self.assert_refused(self.show(), "signed for 'rc'")
        broken = dict(json.loads(stable.read_text()), signature=base64.b64encode(bytes(64)).decode())
        self.write(stable.name, broken)
        result = self.show()
        self.assert_refused(result, "signature does not verify")
        self.assertEqual(result.stdout, "")
        for models, reason in (
            ([self.mac, self.mac], "listed twice"),
            ([dict(self.mac, payloadDigest="bad")], "payloadDigest"),
            ([self.mac, dict(self.other, payloadDigest="sha256:" + "a" * 64)], "one payload digest"),
            ([dict(self.mac, engineVersion=None)], "engineVersion"),
        ):
            self.envelope("stable", models)
            result = self.show("--board", "apple,j316c")
            self.assert_refused(result, reason)
            self.assertEqual(result.stdout, "")


@unittest.skipIf(OPENSSL is None, "OpenSSL 3 is required")
class PromotionTests(ReleaseTestCase):
    """Promotion re-signs a published catalog's pins for rc or stable."""

    def setUp(self) -> None:
        super().setUp()
        self.host = self.directory / "scratch-host"

    def publish(self, channel: str, envelope: Path) -> subprocess.CompletedProcess:
        return self.run_tool("publish", "--channel", channel, "--envelope", str(envelope),
                             "--host", f"scratch:{self.host}", "--trust-root", str(self.trust_root))

    def published_edge(self) -> Path:
        envelope = self.signed_at(NOW, "edge")
        self.assertEqual(self.publish("edge", envelope).returncode, 0)
        return envelope

    def promote(self, channel: str = "rc", source: str = "edge", now: str = LATER, out: str = "promoted",
                *extra: str) -> subprocess.CompletedProcess:
        return self.run_tool("promote", "--channel", channel, "--source", source, "--host", f"scratch:{self.host}",
                             "--trust-root", str(self.trust_root), "--check-live", "--now", now,
                             "--out", str(self.directory / out), *extra)

    def signed_catalog(self, envelope: Path) -> tuple[bytes, dict]:
        catalog, _ = release.decode_envelope(envelope.read_bytes())
        return catalog, json.loads(catalog)

    def test_a_dry_run_promotes_the_edge_bytes_to_rc_then_stable(self) -> None:
        edge = self.published_edge()
        edge_bytes, edge_catalog = self.signed_catalog(edge)
        envelopes = {}
        for channel, source, now in (("rc", "edge", LATER), ("stable", "rc", LATEST)):
            result = self.promote(channel, source, now, f"{channel}-unsigned")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("mode=dry-run", result.stdout)
            catalog = self.directory / f"{channel}-unsigned" / f"catalog-{channel}.json"
            self.assertEqual((self.directory / f"{channel}-unsigned" / "channel").read_text(), f"{channel}\n")
            checked = self.run_tool("check-promotion", "--channel", channel, "--source-channel", source,
                                    "--catalog", str(catalog), "--trust-root", str(self.trust_root),
                                    "--source", str(self.directory / f"{channel}-unsigned" / "source.signed.json"))
            self.assertEqual(checked.returncode, 0, checked.stderr)
            self.assertEqual(self.sign(catalog, out=f"{channel}-signed").returncode, 0)
            envelopes[channel] = self.directory / f"{channel}-signed" / f"catalog-{channel}.signed.json"
            published = self.publish(channel, envelopes[channel])
            self.assertEqual(published.returncode, 0, published.stderr)

        sequences = [edge_catalog["sequence"]]
        for channel, now in (("rc", LATER), ("stable", LATEST)):
            verified = self.run_tool("verify-envelope", "--envelope", str(envelopes[channel]),
                                     "--trust-root", str(self.trust_root))
            self.assertIn("catalog_signature=passed", verified.stdout)
            _, catalog = self.signed_catalog(envelopes[channel])
            sequences.append(catalog["sequence"])
            self.assertEqual(catalog["issuedAt"], now)
            # The promoted catalog says which channel serves it.
            self.assertEqual(catalog["channel"], channel)
            self.assertEqual(edge_catalog["channel"], "edge")
            # Everything but the models is edge's, unchanged.
            for key in set(edge_catalog) | set(catalog):
                if key not in ("sequence", "issuedAt", "channel", "models"):
                    self.assertEqual(catalog.get(key), edge_catalog.get(key), key)
            # Edge offers the M4 Macs; rc and stable do not, so promotion drops
            # them and keeps every other model byte for byte.
            edge_models = {model["deviceIdentifier"]: model for model in edge_catalog["models"]}
            promoted_models = {model["deviceIdentifier"]: model for model in catalog["models"]}
            self.assertEqual(set(edge_models) - set(promoted_models),
                             set(release.supported_models.boards_for("edge")) - set(release.supported_models.boards_for(channel)))
            for identifier, model in promoted_models.items():
                self.assertEqual(model, release.without_note(edge_models[identifier]), identifier)
            for model in catalog["models"]:
                self.assertEqual(model["payloadDigest"], f"sha256:{sha(PAYLOAD)}")
                self.assertEqual(model["engineDigest"], f"sha256:{sha(ENGINE)}")
                self.assertEqual(model["metadataDigest"], f"sha256:{sha(METADATA)}")
                self.assertEqual(model["evidenceRevision"], IMAGE)
        self.assertEqual(sequences, sorted(set(sequences)))
        # Edge is untouched and nothing reached a real host.
        self.assertEqual((self.host / "catalog-edge.signed.json").read_bytes(), edge.read_bytes())
        self.assertEqual(sorted(path.name for path in self.host.iterdir()),
                         ["catalog-edge.signed.json", "catalog-rc.signed.json", "catalog-stable.signed.json"])
        self.assertEqual(self.calls.read_text(), "", "a dry run must not call any host tool")

    def test_promotion_rereads_every_pinned_artifact_and_uploads_nothing(self) -> None:
        self.published_edge()
        served = {part["url"]: data for part, data in zip(payload_document()["parts"], PAYLOAD_PARTS)}
        served[engine_document()["url"]] = ENGINE
        served[artifact(IMAGE, "installer_data.json", METADATA)["url"]] = METADATA
        requested = []

        def fake_open(url, timeout=60, headers=None):
            requested.append(url)
            return contextlib.closing(io.BytesIO(served[url]))

        arguments = ["promote", "--channel", "rc", "--source", "edge", "--host", f"scratch:{self.host}",
                     "--trust-root", str(self.trust_root), "--verify-remote", "--now", LATER,
                     "--out", str(self.directory / "remote")]
        saved = release.open_url, dict(os.environ)
        release.open_url = fake_open
        os.environ.update(PATH=self.environment["PATH"], OMARCHY_OPENSSL=OPENSSL)
        os.environ.pop("GITHUB_REPOSITORY", None)
        try:
            output = io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                self.assertEqual(release.main(arguments), 0, output.getvalue())
            self.assertEqual(sorted(requested), sorted(served))
            first = payload_document()["parts"][0]["url"]
            served[first] = served[first][:-1] + b"X"
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                self.assertEqual(release.main(arguments), 1)
            self.assertIn("not the pinned", output.getvalue())
        finally:
            release.open_url = saved[0]
            os.environ.clear()
            os.environ.update(saved[1])
        self.assertEqual(self.calls.read_text(), "")

    def test_a_tampered_source_catalog_is_refused(self) -> None:
        self.assert_refused(self.promote(), "no edge catalog is published")
        edge = self.published_edge()
        served = self.host / "catalog-edge.signed.json"

        document = json.loads(edge.read_text())
        catalog = base64.b64decode(document["catalog"]).replace(
            f"sha256:{sha(PAYLOAD)}".encode(), f"sha256:{'f' * 64}".encode())
        document["catalog"] = base64.b64encode(catalog).decode()
        served.write_text(json.dumps(document))
        self.assert_refused(self.promote(), "does not verify")

        other = self.directory / "other"
        other.mkdir()
        other_key, _ = generate_key(other)
        result = self.prepare("default", None, "foreign")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.sign(self.directory / "foreign" / "catalog-edge.json", key=other_key,
                                   trust_root=other / "trust-root.ed25519.pub", out="foreign-signed").returncode, 0)
        shutil.copyfile(self.directory / "foreign-signed" / "catalog-edge.signed.json", served)
        self.assert_refused(self.promote(), "does not verify")

        shutil.copyfile(edge, served)
        edge_sha256 = sha(self.signed_catalog(edge)[0])
        self.assert_refused(self.promote("rc", "edge", LATER, "promoted", "--source-sha256", "e" * 64),
                            f"sha256 {edge_sha256}, not the pinned")
        self.assertFalse((self.directory / "promoted").exists())
        self.assertEqual(self.promote("rc", "edge", LATER, "promoted", "--source-sha256", edge_sha256).returncode, 0)

    def test_real_promotion_is_parked_without_the_explicit_input(self) -> None:
        edge = self.published_edge()
        edge_sha256 = sha(self.signed_catalog(edge)[0])
        pin = ("--source-sha256", edge_sha256)
        self.assert_refused(self.promote("rc", "edge", LATER, "real", "--real", *pin), "promotion is parked")
        self.assert_refused(self.promote("rc", "edge", LATER, "real", "--real", "--confirm", "promote-stable", *pin),
                            "--confirm promote-rc")
        self.assert_refused(self.promote("rc", "edge", LATER, "real", "--real", "--confirm", "promote-rc"),
                            "must pin the source catalog")
        self.assertFalse((self.directory / "real").exists())
        result = self.promote("rc", "edge", LATER, "real", "--real", "--confirm", "promote-rc", *pin)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("mode=real", result.stdout)

    def test_the_signing_job_rechecks_the_promotion(self) -> None:
        self.published_edge()
        self.assertEqual(self.promote().returncode, 0)
        out = self.directory / "promoted"
        catalog_path = out / "catalog-rc.json"
        original = json.loads(catalog_path.read_text())

        def check(document: dict | None = None, source: Path = out / "source.signed.json",
                  name: str = "catalog-rc.json") -> subprocess.CompletedProcess:
            path = catalog_path if document is None else self.write(name, document)
            return self.run_tool("check-promotion", "--channel", "rc", "--source-channel", "edge",
                                 "--catalog", str(path), "--source", str(source), "--trust-root", str(self.trust_root))

        self.assertEqual(check().returncode, 0)
        source_sha256 = sha(release.decode_envelope((out / "source.signed.json").read_bytes())[0])
        pinned = self.run_tool("check-promotion", "--channel", "rc", "--source-channel", "edge",
                               "--catalog", str(catalog_path), "--source", str(out / "source.signed.json"),
                               "--trust-root", str(self.trust_root), "--source-sha256", source_sha256)
        self.assertEqual(pinned.returncode, 0, pinned.stderr)
        mispinned = self.run_tool("check-promotion", "--channel", "rc", "--source-channel", "edge",
                                  "--catalog", str(catalog_path), "--source", str(out / "source.signed.json"),
                                  "--trust-root", str(self.trust_root), "--source-sha256", "d" * 64)
        self.assert_refused(mispinned, "not the pinned")
        changed = json.loads(json.dumps(original))
        changed["models"][0]["engineDigest"] = f"sha256:{'a' * 64}"
        self.assert_refused(check(changed, name="catalog-rc.json"),
                            "changes what a Mac pins: apple,j180d")
        changed = json.loads(json.dumps(original))
        changed["models"][0]["payloadArtifact"]["parts"][0]["sourceURL"] = f"{release_base('other')}/{ZIP}.part00"
        self.assert_refused(check(changed, name="catalog-rc.json"), "changes what a Mac pins")
        changed = dict(original, installer=dict(original["installer"], minimumVersion="2.0.0"))
        self.assert_refused(check(changed, name="catalog-rc.json"), "installer")
        # Dropping a Mac rc still offers is not a withdrawal: the floor decides.
        changed = dict(original, models=original["models"][1:])
        self.assert_refused(check(changed, name="catalog-rc.json"), "missing Macs it must offer")
        changed = dict(original, sequence=SEQUENCE)
        self.assert_refused(check(changed, name="catalog-rc.json"), "does not follow")
        self.assert_refused(check(original, name="catalog-stable.json"), "must be catalog-rc.json")
        tampered = json.loads((out / "source.signed.json").read_text())
        tampered["signature"] = base64.b64encode(b"\0" * 64).decode()
        self.assert_refused(check(source=self.write("source.signed.json", tampered)), "does not verify")

    def test_promotion_only_moves_forward(self) -> None:
        for channel, source in (("rc", "rc"), ("rc", "stable"), ("edge", "edge"), ("stable", "stable"),
                                ("beta", "edge"), ("rc", "nightly")):
            result = self.promote(channel, source)
            self.assertEqual(result.returncode, 1, (channel, source))
            self.assertIn("refused", result.stderr)

    def test_a_promotion_must_follow_the_published_target(self) -> None:
        self.published_edge()
        self.assertEqual(self.promote("rc", "edge", LATEST, "newer").returncode, 0)
        self.assertEqual(self.sign(self.directory / "newer" / "catalog-rc.json", out="newer-signed").returncode, 0)
        self.assertEqual(self.publish("rc", self.directory / "newer-signed" / "catalog-rc.signed.json").returncode, 0)
        self.assert_refused(self.promote("rc", "edge", LATER, "older"), "does not follow the published rc")



class R2CatalogHostTests(unittest.TestCase):
    ENDPOINT = release.r2_s3.Endpoint("account.r2.cloudflarestorage.com", "omarchy-mac", "id", "secret")
    BASE = release.identity()["INSTALLER_CATALOG_BASE"]

    def host(self, answer=None):
        host = release.R2CatalogHost(self.ENDPOINT, self.BASE)
        sent = []

        def request(method, key, **kwargs):
            sent.append((method, key, kwargs, kwargs["body"].read() if kwargs.get("body") else None))
            if isinstance(answer, Exception):
                raise answer
            return io.BytesIO(b"")
        host.endpoint = type("Endpoint", (), {"request": staticmethod(request)})()
        return host, sent

    def test_the_catalog_is_one_put_at_the_url_apps_read(self) -> None:
        host, sent = self.host()
        envelope = Path(tempfile.mkdtemp()) / "catalog-edge.signed.json"
        self.addCleanup(shutil.rmtree, envelope.parent)
        envelope.write_bytes(b'{"catalog": "x"}')
        host.publish("edge", envelope)
        self.assertEqual(host.describe("edge"), f"{self.BASE}/catalog-edge.signed.json")
        self.assertEqual(host.prefix, self.BASE.split("/", 3)[3] + "/")
        [(method, key, kwargs, body)] = sent
        self.assertEqual((method, key, body), ("PUT", "v1/catalog-edge.signed.json", b'{"catalog": "x"}'))
        self.assertEqual(kwargs["headers"], {"Content-Type": "application/json"})
        self.assertEqual(kwargs["payload_sha256"], hashlib.sha256(b'{"catalog": "x"}').hexdigest())

    def test_a_bucket_lock_over_the_catalogs_is_named(self) -> None:
        locked = urllib.error.HTTPError("x", 403, "Forbidden", None,
                                        io.BytesIO(b"<Error><Code>ObjectLockedByBucketPolicy</Code></Error>"))
        host, _ = self.host(locked)
        envelope = Path(tempfile.mkdtemp()) / "e.json"
        self.addCleanup(shutil.rmtree, envelope.parent)
        envelope.write_bytes(b"{}")
        with self.assertRaisesRegex(release.Refusal, "403 ObjectLockedByBucketPolicy.*bucket lock covers the catalogs"):
            host.publish("edge", envelope)

    def test_fetch_reads_the_unchanged_url_without_a_cached_copy(self) -> None:
        opened = []

        def recording_open(url, timeout=60, headers=None):
            opened.append((url, timeout, headers))
            return io.BytesIO(b"catalog")
        original, release.open_url = release.open_url, recording_open
        self.addCleanup(setattr, release, "open_url", original)
        host, _ = self.host()
        self.assertEqual(host.fetch("edge", timeout=release.READBACK_TIMEOUT), b"catalog")
        self.assertEqual(opened, [(f"{self.BASE}/catalog-edge.signed.json", release.READBACK_TIMEOUT, release.NO_CACHE)])

    def test_without_credentials_r2_is_refused_before_anything(self) -> None:
        environment = {key: value for key, value in os.environ.items() if not key.startswith("R2_")}
        original = os.environ.copy()
        os.environ.clear()
        os.environ.update(environment)
        self.addCleanup(lambda: (os.environ.clear(), os.environ.update(original)))
        with self.assertRaisesRegex(release.Refusal, "no R2 credentials"):
            release.catalog_host("r2")


class ReadBackTests(unittest.TestCase):
    """The publish readback outlasts a stale cache, but not forever."""

    class Host:
        def __init__(self, replies):
            self.replies = list(replies)
            self.fetches = 0
            self.timeouts: list[float] = []

        def describe(self, channel: str) -> str:
            return f"host/catalog-{channel}.signed.json"

        def fetch(self, channel: str, timeout: float = 60, retry: bool = True) -> bytes | None:
            self.fetches += 1
            self.timeouts.append(timeout)
            reply = self.replies.pop(0) if self.replies else b"stale"
            if isinstance(reply, Exception):
                raise reply
            return reply

    def read_back(self, host) -> list[int]:
        slept: list[int] = []
        with contextlib.redirect_stderr(io.StringIO()):
            release.read_back(host, "edge", b"new", sleep=slept.append)
        return slept

    def test_a_cache_stale_for_over_a_minute_is_ridden_out(self) -> None:
        host = self.Host([b"old"] * 8 + [b"new"])
        slept = self.read_back(host)
        self.assertEqual(host.fetches, 9)
        self.assertGreater(sum(slept), 61, "2026-10-21 served the old asset 61 s after the upload")
        self.assertLessEqual(sum(slept), sum(release.READBACK_DELAYS))

    def test_the_first_read_needs_no_wait(self) -> None:
        self.assertEqual(self.read_back(self.Host([b"new"])), [])

    def test_transient_errors_are_retried(self) -> None:
        host = self.Host([OSError("reset"), urllib.error.URLError("timeout"), None, b"new"])
        self.assertEqual(len(self.read_back(host)), 3)
        self.assertEqual(host.fetches, 4)

    def test_a_catalog_that_never_appears_is_refused(self) -> None:
        host = self.Host([])
        with self.assertRaisesRegex(release.Refusal, "does not serve the catalog just published"):
            self.read_back(host)
        self.assertEqual(host.fetches, len(release.READBACK_DELAYS) + 1)

    def test_the_window_stays_bounded(self) -> None:
        self.assertGreaterEqual(sum(release.READBACK_DELAYS), 240)
        self.assertLessEqual(sum(release.READBACK_DELAYS), 600)

    def test_every_fetch_hanging_still_ends_inside_the_publish_job(self) -> None:
        host = self.Host([])
        with self.assertRaises(release.Refusal):
            self.read_back(host)
        self.assertEqual(set(host.timeouts), {release.READBACK_TIMEOUT})
        worst = sum(release.READBACK_DELAYS) + (len(release.READBACK_DELAYS) + 1) * release.READBACK_TIMEOUT
        self.assertLess(worst, 12 * 60, "mac-catalog-sign.yml's publish job has 15 minutes, checkout and the swap included")

    def test_a_stale_read_is_logged(self) -> None:
        log = io.StringIO()
        with contextlib.redirect_stderr(log):
            release.read_back(self.Host([b"old", b"new"]), "edge", b"new", sleep=lambda seconds: None)
        self.assertIn("serves 3 other bytes", log.getvalue())

    def test_the_github_host_asks_for_an_uncached_copy(self) -> None:
        sent = []

        class Response(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        def recording_open(url, timeout=60, headers=None):
            sent.append((url, timeout, headers))
            return Response(b"catalog")
        original, release.open_url = release.open_url, recording_open
        self.addCleanup(setattr, release, "open_url", original)
        host = release.GitHubReleaseHost("omacom/omarchy-mac-installer")
        self.assertEqual(host.fetch("edge", timeout=release.READBACK_TIMEOUT), b"catalog")
        self.assertEqual(sent, [(host.describe("edge"), release.READBACK_TIMEOUT, release.NO_CACHE)])
        self.assertEqual(release.NO_CACHE["Cache-Control"], "no-cache")

    def test_open_url_puts_the_headers_on_the_request(self) -> None:
        opened = []

        class Opener:
            def open(self, request, timeout=None):
                opened.append((request, timeout))
                return io.BytesIO(b"")
        original = release.urllib.request.build_opener
        release.urllib.request.build_opener = lambda *handlers: Opener()
        self.addCleanup(setattr, release.urllib.request, "build_opener", original)
        release.open_url("https://example.invalid/catalog", timeout=7, headers=release.NO_CACHE)
        request, timeout = opened[0]
        self.assertEqual(timeout, 7)
        self.assertEqual(request.get_header("Cache-control"), "no-cache")
        self.assertEqual(request.get_header("Pragma"), "no-cache")
        self.assertEqual(request.get_header("User-agent"), "omarchy-mac-catalog")


@unittest.skipIf(OPENSSL is None, "OpenSSL 3 is required")
class SchemaFiveAndTombstoneTests(ReleaseTestCase):
    def test_prepare_schema_5_emits_per_board_minimum_installer_version_and_preview_notes(self) -> None:
        result = self.prepare("default", None, "out-s5", "--schema", "5")
        self.assertEqual(result.returncode, 0, result.stderr)
        catalog_path = self.directory / "out-s5" / "catalog-edge.json"
        catalog = json.loads(catalog_path.read_text())

        self.assertEqual(catalog["schemaVersion"], 5)
        self.assertEqual(catalog["channel"], "edge")
        self.assertNotIn("expiresAt", catalog)
        minimums = release.supported_models.app_minimums()
        notes = release.supported_models.notes()
        for model in catalog["models"]:
            identifier = model["deviceIdentifier"]
            self.assertEqual(model.get("minimumInstallerVersion"), minimums.get(identifier))
            self.assertEqual(model.get("previewNote"), notes.get(identifier))

        # Signs, wraps envelope, verifies envelope, and passes Swift verify.
        signed = self.sign(catalog_path, out="signed-s5")
        self.assertEqual(signed.returncode, 0, signed.stderr)
        envelope = self.directory / "signed-s5" / "catalog-edge.signed.json"
        verified = self.run_tool(
            "verify-envelope", "--envelope", str(envelope), "--trust-root", str(self.trust_root),
            "--expect-sha256", sha(catalog_path.read_bytes()),
        )
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertIn("catalog_signature=passed", verified.stdout)

        # Default prepare (without --schema) stays Schema 4 without minimumInstallerVersion.
        default_path = self.built_catalog()
        default_catalog = json.loads(default_path.read_text())
        self.assertEqual(default_catalog["schemaVersion"], 4)
        for model in default_catalog["models"]:
            self.assertNotIn("minimumInstallerVersion", model)

    def test_schema_5_allows_lower_top_level_minimum_when_single_board_needs_newer_app(self) -> None:
        # Simulate a future board with app_minimum 2.6.0 while top-level stays 2.5.0
        # and latestVersion is 2.6.0.
        real_minimums = release.supported_models.app_minimums
        patched_minimums = lambda *a, **k: dict(real_minimums(*a, **k), **{"apple,j616s": "2.6.0"})
        release.supported_models.app_minimums = patched_minimums
        self.addCleanup(setattr, release.supported_models, "app_minimums", real_minimums)

        installer = {
            "minimumVersion": "2.5.0",
            "latestVersion": "2.6.0",
            "downloadURL": f"{release_base('app-v2.6.0')}/Omarchy-Installer.dmg",
        }
        now = datetime.datetime(2026, 10, 14, tzinfo=datetime.timezone.utc)
        catalog = release.build_catalog(
            "edge", IMAGE, payload_document(), engine_document(),
            artifact(IMAGE, "installer_data.json", METADATA),
            evidence_document(), installer, now, schema_version=5,
        )
        by_id = {m["deviceIdentifier"]: m for m in catalog["models"]}
        self.assertEqual(by_id["apple,j616s"]["minimumInstallerVersion"], "2.6.0")
        self.assertEqual(by_id["apple,j700"]["minimumInstallerVersion"], "2.3.17")
        self.assertNotIn("minimumInstallerVersion", by_id["apple,j274"])

        # Schema 4 still refuses 2.5.0 top-level when j616s needs 2.6.0.
        with self.assertRaisesRegex(release.Refusal, "apple,j616s needs app 2.6.0"):
            release.build_catalog(
                "edge", IMAGE, payload_document(), engine_document(),
                artifact(IMAGE, "installer_data.json", METADATA),
                evidence_document(), installer, now, schema_version=4,
            )

    def test_tombstone_generates_channel_bound_schema_4_catalogs_preserving_models(self) -> None:
        # Prepare and sign a Schema-5 edge catalog as the source.
        self.assertEqual(self.prepare("default", None, "src-edge", "--schema", "5").returncode, 0)
        self.assertEqual(
            self.sign(self.directory / "src-edge" / "catalog-edge.json", out="src-signed").returncode,
            0,
        )
        source_envelope = self.directory / "src-signed" / "catalog-edge.signed.json"
        tombstone_installer = self.write(
            "tombstone-installer.json",
            {
                "minimumVersion": "2.5.0",
                "latestVersion": "2.5.0",
                "downloadURL": f"{release_base('app-v2.5.0')}/Omarchy-Installer.dmg",
            },
        )
        later = "2026-10-15T00:00:00Z"

        # Generate three distinct channel-bound Schema-4 tombstones (edge, rc, stable).
        for channel in ("edge", "rc", "stable"):
            out_dir = self.directory / f"tomb-{channel}"
            result = self.run_tool(
                "tombstone",
                "--channel", channel,
                "--source-channel", "edge",
                "--source-envelope", str(source_envelope),
                "--installer", str(tombstone_installer),
                "--trust-root", str(self.trust_root),
                "--now", later,
                "--out", str(out_dir),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            catalog_path = out_dir / f"catalog-{channel}.json"
            tombstone = json.loads(catalog_path.read_text())

            self.assertEqual(tombstone["schemaVersion"], 4)
            self.assertEqual(tombstone["channel"], channel)
            self.assertNotIn("expiresAt", tombstone)
            self.assertEqual(tombstone["installer"]["minimumVersion"], "2.5.0")
            self.assertEqual(tombstone["installer"]["latestVersion"], "2.5.0")
            self.assertEqual(
                [m["deviceIdentifier"] for m in tombstone["models"]],
                release.supported_models.boards_for(channel),
            )
            self.assertTrue(len(tombstone["models"]) > 0, "tombstone must never emit models: []")
            for model in tombstone["models"]:
                self.assertNotIn("minimumInstallerVersion", model)
                if channel != "edge":
                    self.assertNotIn("previewNote", model)

            # Tombstone signs, verifies, and can be published cleanly.
            signed = self.sign(catalog_path, out=f"tomb-{channel}-signed")
            self.assertEqual(signed.returncode, 0, signed.stderr)
            envelope = self.directory / f"tomb-{channel}-signed" / f"catalog-{channel}.signed.json"
            verified = self.run_tool(
                "verify-envelope", "--envelope", str(envelope), "--trust-root", str(self.trust_root),
            )
            self.assertEqual(verified.returncode, 0, verified.stderr)

            if platform.system() == "Darwin" and shutil.which("xcrun"):
                signature = self.directory / f"tomb-{channel}-signed" / f"catalog-{channel}.json.sig"
                swift = subprocess.run(
                    ["xcrun", "swift", str(SIGNING_TOOL), "verify", str(self.trust_root),
                     str(catalog_path), str(signature)],
                    capture_output=True, text=True,
                )
                self.assertEqual(swift.stdout.strip(), "catalog_signature=passed", swift.stderr)

    def test_tombstone_supports_stable_source_across_all_channels_and_future_manifest_growth(self) -> None:
        # Prepare a signed stable Schema-4 catalog (35 models) as the last valid
        # stopgap stable release (per bundled-catalog-study.md:207).
        stable_payload = artifact(STABLE_IMAGE, STABLE_ZIP, PAYLOAD)
        stable_meta = artifact(STABLE_IMAGE, "installer_data.json", METADATA)
        stable_evidence = dict(evidence_document(), image=STABLE_IMAGE)
        prepared = self.run_tool(
            "prepare", "--channel", "stable", "--image", STABLE_IMAGE,
            "--payload", str(self.write("stable-payload.json", stable_payload)),
            "--engine", str(self.write("stable-engine.json", engine_document())),
            "--installer-data", str(self.write("stable-meta.json", stable_meta)),
            "--evidence", str(self.write("stable-evidence.json", stable_evidence)),
            "--installer", str(self.write("stable-installer.json", installer_document())),
            "--now", NOW, "--out", str(self.directory / "src-stable"),
        )
        self.assertEqual(prepared.returncode, 0, prepared.stderr)
        self.assertEqual(
            self.sign(self.directory / "src-stable" / "catalog-stable.json", out="src-stable-signed").returncode,
            0,
        )
        source_envelope = self.directory / "src-stable-signed" / "catalog-stable.signed.json"
        tombstone_installer = self.write(
            "tombstone-stable-installer.json",
            {
                "minimumVersion": "2.6.0",
                "latestVersion": "2.6.0",
                "downloadURL": f"{release_base('app-v2.6.0')}/Omarchy-Installer.dmg",
            },
        )
        later = "2026-10-15T00:00:00Z"
        scratch_host = self.directory / "scratch-stopgap"

        # Generate, sign (--tombstone), and publish (--tombstone) all three
        # channel-bound Schema-4 stopgap tombstones from the last valid stable
        # catalog, preserving all 35 stable models (even on edge!).
        for channel in ("edge", "rc", "stable"):
            out_dir = self.directory / f"tomb-from-stable-{channel}"
            result = self.run_tool(
                "tombstone",
                "--channel", channel,
                "--source-channel", "stable",
                "--source-envelope", str(source_envelope),
                "--installer", str(tombstone_installer),
                "--trust-root", str(self.trust_root),
                "--now", later,
                "--out", str(out_dir),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            catalog_path = out_dir / f"catalog-{channel}.json"
            tombstone = json.loads(catalog_path.read_text())
            self.assertEqual(tombstone["schemaVersion"], 4)
            self.assertEqual(tombstone["channel"], channel)
            self.assertEqual(
                [m["deviceIdentifier"] for m in tombstone["models"]],
                release.supported_models.boards_for("stable"),
            )

            signed = self.run_tool(
                "sign", "--tombstone", "--key-env", "CATALOG_SIGNING_KEY",
                "--catalog", str(catalog_path),
                "--trust-root", str(self.trust_root),
                "--out", str(self.directory / f"tomb-from-stable-{channel}-signed"),
                environment=dict(self.environment, CATALOG_SIGNING_KEY=self.key),
            )
            self.assertEqual(signed.returncode, 0, signed.stderr)
            envelope = self.directory / f"tomb-from-stable-{channel}-signed" / f"catalog-{channel}.signed.json"
            published = self.run_tool(
                "publish", "--tombstone", "--channel", channel,
                "--envelope", str(envelope),
                "--host", f"scratch:{scratch_host}",
                "--trust-root", str(self.trust_root),
            )
            self.assertEqual(published.returncode, 0, published.stderr)

        # Even if supported-models.json later adds a brand-new /v1 board to edge,
        # build_tombstone_catalog preserves the last valid stopgap model list.
        real_boards_for = release.supported_models.boards_for
        release.supported_models.boards_for = (
            lambda ch, *a, **k: sorted(real_boards_for(ch, *a, **k) + (["apple,k999"] if ch == "edge" else []))
        )
        self.addCleanup(setattr, release.supported_models, "boards_for", real_boards_for)
        stable_source = json.loads((self.directory / "src-stable" / "catalog-stable.json").read_text())
        grown = release.build_tombstone_catalog(
            stable_source,
            "edge",
            json.loads(tombstone_installer.read_text()),
            datetime.datetime(2026, 10, 15, tzinfo=datetime.timezone.utc),
            source_channel="stable",
        )
        self.assertEqual(
            [m["deviceIdentifier"] for m in grown["models"]],
            real_boards_for("stable"),
        )

    def test_tombstone_refuses_non_upgrading_floor_per_board_downgrade_url_mismatch_and_channelless_s5(self) -> None:
        catalog_path = self.built_catalog()
        source = json.loads(catalog_path.read_text())
        now = datetime.datetime(2026, 10, 15, tzinfo=datetime.timezone.utc)
        tombstone_installer = {
            "minimumVersion": "2.6.0",
            "latestVersion": "2.6.0",
            "downloadURL": f"{release_base('app-v2.6.0')}/Omarchy-Installer.dmg",
        }

        # Empty models[] source must be refused (never emit models: []).
        with self.assertRaisesRegex(release.Refusal, "never models: \\[\\]"):
            release.build_tombstone_catalog(
                dict(source, models=[]), "edge", tombstone_installer, now
            )

        # Below cutover floor (e.g. 2.3.17 or 2.4.2) must be refused so pre-2.5.0 apps cannot install.
        for low_version in ("2.3.17", "2.4.2"):
            non_upgrading = {
                "minimumVersion": low_version,
                "latestVersion": low_version,
                "downloadURL": f"{release_base(f'app-v{low_version}')}/Omarchy-Installer.dmg",
            }
            with self.assertRaisesRegex(release.Refusal, "must require at least installer 2.5.0"):
                release.build_tombstone_catalog(source, "edge", non_upgrading, now)

        # Equal Schema-4 source floor (2.5.0 -> 2.5.0) must be refused (must strictly upgrade).
        s4_250_installer = {
            "minimumVersion": "2.5.0",
            "latestVersion": "2.5.0",
            "downloadURL": f"{release_base('app-v2.5.0')}/Omarchy-Installer.dmg",
        }
        s4_250 = dict(source, installer=dict(s4_250_installer))
        with self.assertRaisesRegex(release.Refusal, "must strictly exceed"):
            release.build_tombstone_catalog(s4_250, "edge", s4_250_installer, now)

        # Schema-5 source with per-board minimumInstallerVersion 2.6.0 cannot be downgraded to 2.5.0.
        s5_models = [dict(m) for m in source["models"]]
        s5_models[0]["minimumInstallerVersion"] = "2.6.0"
        s5_source = dict(
            source,
            schemaVersion=5,
            installer={
                "minimumVersion": "2.5.0",
                "latestVersion": "2.6.0",
                "downloadURL": f"{release_base('app-v2.6.0')}/Omarchy-Installer.dmg",
            },
            models=s5_models,
        )
        with self.assertRaisesRegex(release.Refusal, "highest floor 2.6.0"):
            release.build_tombstone_catalog(s5_source, "edge", s4_250_installer, now)
        # Upgrading to 2.6.0 succeeds.
        tomb_260 = release.build_tombstone_catalog(
            s5_source,
            "edge",
            tombstone_installer,
            now,
        )
        self.assertEqual(tomb_260["installer"]["minimumVersion"], "2.6.0")

        # downloadURL embedding a mismatched version (2.3.17 while latestVersion is 2.6.0) is refused.
        mismatched_url = {
            "minimumVersion": "2.6.0",
            "latestVersion": "2.6.0",
            "downloadURL": f"{release_base('app-v2.3.17')}/Omarchy-Installer.dmg",
        }
        with self.assertRaisesRegex(release.Refusal, "does not match installer.latestVersion"):
            release.build_tombstone_catalog(source, "edge", mismatched_url, now)

        # Non-increasing sequence must be refused.
        stale_now = datetime.datetime(2026, 10, 14, tzinfo=datetime.timezone.utc)
        with self.assertRaisesRegex(release.Refusal, "does not follow the source catalog"):
            release.build_tombstone_catalog(source, "edge", tombstone_installer, stale_now)

        # Channel-less Schema-5 source catalog must be refused in BOTH tombstone and promotion.
        channelless_s5 = {k: v for k, v in s5_source.items() if k != "channel"}
        with self.assertRaisesRegex(release.Refusal, "must declare its channel"):
            release.build_tombstone_catalog(
                channelless_s5,
                "edge",
                {
                    "minimumVersion": "2.6.0",
                    "latestVersion": "2.6.0",
                    "downloadURL": f"{release_base('app-v2.6.0')}/Omarchy-Installer.dmg",
                },
                now,
            )
        with self.assertRaisesRegex(release.Refusal, "must declare its channel"):
            release.promote_catalog(channelless_s5, now, "rc", source_channel="edge")

    def test_tombstone_validates_required_schema_4_fields_publish_channels_floor_and_rejects_float_schema(self) -> None:
        catalog_path = self.built_catalog()
        source = json.loads(catalog_path.read_text())
        now = datetime.datetime(2026, 10, 15, tzinfo=datetime.timezone.utc)
        tombstone_installer = {
            "minimumVersion": "2.5.0",
            "latestVersion": "2.5.0",
            "downloadURL": f"{release_base('app-v2.5.0')}/Omarchy-Installer.dmg",
        }

        # B2.2: Missing engineVersion (or invalid evidenceRevision / asahiInstallerTag / operation) is refused.
        missing_engine_version = json.loads(json.dumps(source))
        del missing_engine_version["models"][0]["engineVersion"]
        with self.assertRaisesRegex(release.Refusal, "missing or invalid engineVersion"):
            release.build_tombstone_catalog(missing_engine_version, "edge", tombstone_installer, now)

        bad_evidence = json.loads(json.dumps(source))
        bad_evidence["models"][0]["evidenceRevision"] = "BAD UPPERCASE!"
        with self.assertRaisesRegex(release.Refusal, "evidenceRevision is invalid"):
            release.build_tombstone_catalog(bad_evidence, "edge", tombstone_installer, now)
        missing_evidence = json.loads(json.dumps(source))
        del missing_evidence["models"][0]["evidenceRevision"]
        with self.assertRaisesRegex(release.Refusal, "missing or invalid evidenceRevision"):
            release.build_tombstone_catalog(missing_evidence, "edge", tombstone_installer, now)

        bad_operation = json.loads(json.dumps(source))
        bad_operation["models"][0]["operation"] = "repair-installed-system"
        with self.assertRaisesRegex(release.Refusal, "unsupported operation"):
            release.build_tombstone_catalog(bad_operation, "edge", tombstone_installer, now)

        # B2.1: Direct `publish-channels envelope --tombstone` rejects a 2.3.17 floor and missing installer block.
        seed = base64.b64decode(self.key)
        low_floor_catalog = dict(
            source,
            installer={
                "minimumVersion": "2.3.17",
                "latestVersion": "2.3.17",
                "downloadURL": f"{release_base('app-v2.3.17')}/Omarchy-Installer.dmg",
            },
        )
        for label, bad_catalog in (
            ("low-floor", low_floor_catalog),  # installer.minimumVersion is 2.3.17
            ("no-installer", {k: v for k, v in source.items() if k != "installer"}),
            ("missing-engine-version", dict(missing_engine_version, installer=tombstone_installer)),
        ):
            bad_path = self.directory / f"bad-tomb-{label}.json"
            bad_path.write_bytes(release.catalog_bytes(bad_catalog))
            sig_path = self.directory / f"bad-tomb-{label}.sig"
            sig_path.write_bytes(release.openssl_sign(OPENSSL, seed, bad_path))
            out_env = self.directory / f"bad-tomb-{label}.signed.json"
            with self.assertRaisesRegex(release.Refusal, "publish-channels envelope failed"):
                release.make_envelope(bad_path, sig_path, out_env, self.trust_root, tombstone=True)

        # B3.2: Float schemaVersion (5.0 / 4.0) is refused across build, tombstone, promote, and verify_envelope.
        for bad_schema in (5.0, 4.0, True):
            with self.assertRaisesRegex(release.Refusal, "unsupported schema version"):
                release.build_catalog(
                    "edge", IMAGE, payload_document(), engine_document(),
                    artifact(IMAGE, "installer_data.json", METADATA),
                    evidence_document(), installer_document(), now, schema_version=bad_schema,
                )
            float_source = dict(source, schemaVersion=bad_schema)
            with self.assertRaisesRegex(release.Refusal, "not a schema 4 or 5 catalog"):
                release.build_tombstone_catalog(float_source, "edge", tombstone_installer, now)
            with self.assertRaisesRegex(release.Refusal, "not a schema 4 or 5 catalog"):
                release.promote_catalog(float_source, now, "rc", source_channel="edge")
            float_bytes = (json.dumps(float_source) + "\n").encode()
            float_path = self.directory / f"float-schema-{bad_schema}.json"
            float_path.write_bytes(float_bytes)
            sig = release.openssl_sign(OPENSSL, seed, float_path)
            envelope_bytes = json.dumps({
                "schema_version": 1,
                "catalog": base64.b64encode(float_bytes).decode(),
                "signature": base64.b64encode(sig).decode(),
            }).encode()
            with self.assertRaisesRegex(release.Refusal, "not a schema 4 or 5 catalog"):
                release.verify_envelope(envelope_bytes, self.trust_root.read_bytes(), OPENSSL)

    def test_rejects_trailing_newlines_uint64_overflows_bad_sequences_and_malformed_urls(self) -> None:
        catalog_path = self.built_catalog()
        source = json.loads(catalog_path.read_text())
        now = datetime.datetime(2026, 10, 15, tzinfo=datetime.timezone.utc)
        seed = base64.b64decode(self.key)
        tombstone_installer = {
            "minimumVersion": "2.6.0",
            "latestVersion": "2.6.0",
            "downloadURL": f"{release_base('app-v2.6.0')}/Omarchy-Installer.dmg",
        }

        # B2.2: Trailing newline in digests / versions / revisions / filenames is rejected (\Z + fullmatch).
        for field in (
            "engineDigest",
            "payloadDigest",
            "metadataDigest",
            "engineVersion",
            "evidenceRevision",
            "asahiInstallerTag",
            "downstreamRevision",
        ):
            nl_source = json.loads(json.dumps(source))
            for model in nl_source["models"]:
                model[field] = model[field] + "\n"
            with self.assertRaises(release.Refusal, msg=field):
                release.build_tombstone_catalog(nl_source, "edge", tombstone_installer, now)
        nl_engine_digest = json.loads(json.dumps(source))
        for model in nl_engine_digest["models"]:
            model["engineDigest"] = model["engineDigest"] + "\n"
        with self.assertRaises(release.Refusal):
            release.catalog_engine_digest(nl_engine_digest)
        with self.assertRaises(release.Refusal):
            release.catalog_payload_digest(
                {
                    **source,
                    "models": [{**m, "payloadDigest": m["payloadDigest"] + "\n"} for m in source["models"]],
                }
            )
        bad_artifact = artifact(IMAGE, "installer_data.json\n", METADATA)
        with self.assertRaises(release.Refusal):
            release.check_artifact(bad_artifact, "installer_data")

        # B2.2: sizeBytes >= 2**64 (Swift UInt64 overflow) is rejected in check_artifact and tombstones.
        overflow_u64 = 1 << 64
        overflow_artifact = artifact(IMAGE, "installer_data.json", METADATA)
        overflow_artifact["sizeBytes"] = overflow_u64
        with self.assertRaisesRegex(release.Refusal, "uint64"):
            release.check_artifact(overflow_artifact, "installer_data")
        overflow_size_source = json.loads(json.dumps(source))
        for model in overflow_size_source["models"]:
            model["metadataArtifact"]["sizeBytes"] = overflow_u64
        with self.assertRaisesRegex(release.Refusal, "uint64"):
            release.build_tombstone_catalog(overflow_size_source, "edge", tombstone_installer, now)

        # B2.2 & B3.2: sequence must be exact positive int <= UInt64.max across build, tombstone, promote, verify_envelope.
        for bad_seq in (True, 5.0, 0, -1, overflow_u64):
            bad_seq_source = dict(source, sequence=bad_seq)
            with self.assertRaises(release.Refusal, msg=("tombstone", bad_seq)):
                release.build_tombstone_catalog(bad_seq_source, "edge", tombstone_installer, now)
            with self.assertRaises(release.Refusal, msg=("promote", bad_seq)):
                release.promote_catalog(bad_seq_source, now, "rc", source_channel="edge")
            with self.assertRaises(release.Refusal, msg=("check_same_pins_source", bad_seq)):
                release.check_same_pins(bad_seq_source, dict(source, channel="rc", sequence=source["sequence"] + 1), "rc")
            with self.assertRaises(release.Refusal, msg=("check_same_pins_promoted", bad_seq)):
                release.check_same_pins(source, dict(source, channel="rc", sequence=bad_seq), "rc")
            with self.assertRaises(release.Refusal, msg=("check_tombstone_models", bad_seq)):
                release.check_tombstone_models(bad_seq_source)
            seq_bytes = (json.dumps(bad_seq_source) + "\n").encode()
            seq_path = self.directory / f"bad-seq-{bad_seq}.json"
            seq_path.write_bytes(seq_bytes)
            sig = release.openssl_sign(OPENSSL, seed, seq_path)
            envelope_bytes = json.dumps({
                "schema_version": 1,
                "catalog": base64.b64encode(seq_bytes).decode(),
                "signature": base64.b64encode(sig).decode(),
            }).encode()
            with self.assertRaises(release.Refusal, msg=("verify_envelope", bad_seq)):
                release.verify_envelope(envelope_bytes, self.trust_root.read_bytes(), OPENSSL)
        # Huge CLI --sequence string fails cleanly as Refusal instead of int_max_str_digits ValueError.
        self.assert_refused(self.prepare("default", None, "bad-seq-huge", "--sequence", "9" * 5000), "positive integer")
        self.assert_refused(self.prepare("default", None, "bad-seq-u64", "--sequence", str(overflow_u64)), "positive integer")

        # Non-blocking polish: malformed bracketed URLs and invalid ports raise Refusal cleanly (not ValueError).
        for bad_url in (
            "https://[::1/app.dmg",
            "https://releases.omarchy.org:99999/mac/installer/app.dmg",
            "https://releases.omarchy.org/mac/installer/app.dmg#",
            "https://releases.omarchy.org/mac/installer/app.dmg?",
            "https://@releases.omarchy.org/mac/installer/app.dmg",
            "https://releases.omarchy.org/mac/installer/app name.dmg",
        ):
            with self.assertRaises(release.Refusal, msg=bad_url):
                release.check_url(bad_url, "installer.downloadURL", release.installer_bases())
            with self.assertRaises(release.Refusal, msg=("tombstone_installer", bad_url)):
                release._check_tombstone_installer({**tombstone_installer, "downloadURL": bad_url})
        bad_ev = evidence_document()
        bad_ev["run_url"] = "https://[::1/run"
        with self.assertRaisesRegex(release.Refusal, "run_url must be https"):
            release.check_evidence(bad_ev, bad_ev["image_sha256"])
        with self.assertRaisesRegex(release.Refusal, "invalid catalog base"):
            release.R2CatalogHost(None, "https://[::1/mac")

        # Round 4 edge cases: optional repairManifestArtifact/repairManifestDigest, promote_catalog string fields, and publish-channels empty-catalog uint64 wrap.
        valid_repair_digest = f"sha256:{sha(METADATA)}"
        valid_repair_artifact = {
            "sourceURL": f"{release_base(IMAGE)}/repair.json",
            "fileName": "repair.json",
            "sizeBytes": len(METADATA),
        }
        repair_ok = json.loads(json.dumps(source))
        for model in repair_ok["models"]:
            model["repairManifestDigest"] = valid_repair_digest
            model["repairManifestArtifact"] = dict(valid_repair_artifact)
        tomb_with_repair = release.build_tombstone_catalog(repair_ok, "edge", tombstone_installer, now)
        self.assertEqual(tomb_with_repair["models"][0]["repairManifestDigest"], valid_repair_digest)
        promo_with_repair = release.promote_catalog(repair_ok, now, "rc", source_channel="edge")
        self.assertEqual(promo_with_repair["models"][0]["repairManifestDigest"], valid_repair_digest)

        for bad_size in (overflow_u64, True, 5.0, 0):
            bad_repair = json.loads(json.dumps(repair_ok))
            bad_repair["models"][0]["repairManifestArtifact"]["sizeBytes"] = bad_size
            with self.assertRaises(release.Refusal, msg=("tombstone-repair-size", bad_size)):
                release.build_tombstone_catalog(bad_repair, "edge", tombstone_installer, now)
            with self.assertRaises(release.Refusal, msg=("promote-repair-size", bad_size)):
                release.promote_catalog(bad_repair, now, "rc", source_channel="edge")
            with self.assertRaises(release.Refusal, msg=("check_tombstone_models-repair-size", bad_size)):
                release.check_tombstone_models(bad_repair)

        nl_repair_digest = json.loads(json.dumps(repair_ok))
        nl_repair_digest["models"][0]["repairManifestDigest"] = valid_repair_digest + "\n"
        with self.assertRaises(release.Refusal):
            release.build_tombstone_catalog(nl_repair_digest, "edge", tombstone_installer, now)
        with self.assertRaises(release.Refusal):
            release.promote_catalog(nl_repair_digest, now, "rc", source_channel="edge")

        orphan_repair = json.loads(json.dumps(repair_ok))
        del orphan_repair["models"][0]["repairManifestDigest"]
        with self.assertRaises(release.Refusal):
            release.build_tombstone_catalog(orphan_repair, "edge", tombstone_installer, now)
        with self.assertRaises(release.Refusal):
            release.promote_catalog(orphan_repair, now, "rc", source_channel="edge")

        orphan_repair_digest = json.loads(json.dumps(repair_ok))
        del orphan_repair_digest["models"][0]["repairManifestArtifact"]
        with self.assertRaises(release.Refusal):
            release.build_tombstone_catalog(orphan_repair_digest, "edge", tombstone_installer, now)
        with self.assertRaises(release.Refusal):
            release.promote_catalog(orphan_repair_digest, now, "rc", source_channel="edge")

        # Direct check_same_pins validates source models too: catches dropped edge-only orphans and bool/float sizeBytes aliasing.
        rc_boards = set(release.supported_models.boards_for("rc"))
        edge_only_idx = next(
            i for i, m in enumerate(source["models"]) if m["deviceIdentifier"] not in rc_boards
        )
        dropped_orphan_source = json.loads(json.dumps(source))
        dropped_orphan_source["models"][edge_only_idx]["repairManifestArtifact"] = dict(valid_repair_artifact)
        promoted_from_clean = release.promote_catalog(source, now, "rc", source_channel="edge")
        with self.assertRaises(release.Refusal):
            release.check_same_pins(dropped_orphan_source, promoted_from_clean, "rc")

        for bad_src_size, int_dst_size in ((True, 1), (5.0, 5)):
            aliased_source = json.loads(json.dumps(repair_ok))
            aliased_promoted = json.loads(json.dumps(promo_with_repair))
            for m in aliased_source["models"]:
                m["repairManifestArtifact"]["sizeBytes"] = bad_src_size
            for m in aliased_promoted["models"]:
                m["repairManifestArtifact"]["sizeBytes"] = int_dst_size
            with self.assertRaises(release.Refusal, msg=("check_same_pins-alias", bad_src_size)):
                release.check_same_pins(aliased_source, aliased_promoted, "rc")

        # promote_catalog rejects trailing newline in revisions, tags, engineVersion, and evidenceRevision.
        for field in (
            "asahiInstallerTag",
            "asahiInstallerRevision",
            "asahiInstallerDataRevision",
            "downstreamRevision",
            "engineVersion",
            "evidenceRevision",
        ):
            nl_promo = json.loads(json.dumps(source))
            nl_promo["models"][0][field] = nl_promo["models"][0][field] + "\n"
            with self.assertRaises(release.Refusal, msg=("promote-nl", field)):
                release.promote_catalog(nl_promo, now, "rc", source_channel="edge")

        # publish-channels empty-catalog rejects 2**64 wrap, 5000-digit, 0, negative, and future sequences without writing output.
        for bad_seq in (str(overflow_u64), str(1 << 63), "9" * 5000, "0", "-1", "abc"):
            out_path = self.directory / f"empty-bad-{abs(hash(bad_seq))}.json"
            proc = subprocess.run(
                [str(release.PUBLISH_CHANNELS), "empty-catalog", "--output", str(out_path), "--sequence", bad_seq],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc.returncode, 0, (bad_seq, proc.stdout, proc.stderr))
            self.assertFalse(out_path.exists(), bad_seq)
        good_empty = self.directory / "empty-good.json"
        proc_ok = subprocess.run(
            [str(release.PUBLISH_CHANNELS), "empty-catalog", "--output", str(good_empty), "--sequence", "1700000000"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
        self.assertEqual(json.loads(good_empty.read_text())["sequence"], 1700000000)


class AutoSignVerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp(prefix="omarchy-catalog-autosign-"))
        self.addCleanup(shutil.rmtree, self.directory)

    def test_catalog_evidence_url_derives_release_evidence_and_refuses_disagreement(self):
        sha = "a" * 64
        catalog_base = release.identity()["INSTALLER_CATALOG_BASE"]
        base = f"{catalog_base}/releases/omarchy-mac-4.6.3-r1-2026.12.24-561ddf31a201"
        catalog = {
            "models": [
                {
                    "deviceIdentifier": "apple,j314s",
                    "payloadDigest": f"sha256:{sha}",
                    "payloadArtifact": {"sourceURL": f"{base}/omarchy-2026.12.24-aarch64-apple-silicon-mac-stable-os-package.zip"},
                },
                {
                    "deviceIdentifier": "apple,j316s",
                    "payloadDigest": f"sha256:{sha}",
                    "payloadArtifact": {"sourceURL": f"{base}/omarchy-2026.12.24-aarch64-apple-silicon-mac-stable-os-package.zip"},
                },
            ]
        }
        url, digest = release.catalog_evidence_url(catalog)
        self.assertEqual(url, f"{base}/acceptance-evidence.json")
        self.assertEqual(digest, sha)

        # Disagreeing payload URLs across models must refuse.
        bad = json.loads(json.dumps(catalog))
        bad["models"][1]["payloadArtifact"]["sourceURL"] = f"{catalog_base}/releases/other/x.zip"
        with self.assertRaisesRegex(release.Refusal, "disagree on payloadArtifact.sourceURL"):
            release.catalog_evidence_url(bad)

        # Untrusted origin must refuse.
        evil = json.loads(json.dumps(catalog))
        for m in evil["models"]:
            m["payloadArtifact"]["sourceURL"] = "https://evil.invalid/v1/releases/x/a.zip"
        with self.assertRaisesRegex(release.Refusal, "allowed release location"):
            release.catalog_evidence_url(evil)

    def test_download_catalog_payload_joins_parts_and_verifies_digest(self):
        part0 = b"first-part-bytes"
        part1 = b"second-part-bytes"
        whole = part0 + part1
        whole_sha = hashlib.sha256(whole).hexdigest()
        catalog_base = release.identity()["INSTALLER_CATALOG_BASE"]
        base = f"{catalog_base}/releases/omarchy-mac-4.6.3-r1-2026.12.24-561ddf31a201"
        artifact = {
            "sourceURL": f"{base}/omarchy-2026.12.24-aarch64-apple-silicon-mac-stable-os-package.zip",
            "fileName": "omarchy-2026.12.24-aarch64-apple-silicon-mac-stable-os-package.zip",
            "sizeBytes": len(whole),
            "parts": [
                {
                    "sourceURL": f"{base}/omarchy-2026.12.24-aarch64-apple-silicon-mac-stable-os-package.zip.part00",
                    "fileName": "omarchy-2026.12.24-aarch64-apple-silicon-mac-stable-os-package.zip.part00",
                    "sizeBytes": len(part0),
                    "sha256": f"sha256:{hashlib.sha256(part0).hexdigest()}",
                },
                {
                    "sourceURL": f"{base}/omarchy-2026.12.24-aarch64-apple-silicon-mac-stable-os-package.zip.part01",
                    "fileName": "omarchy-2026.12.24-aarch64-apple-silicon-mac-stable-os-package.zip.part01",
                    "sizeBytes": len(part1),
                    "sha256": f"sha256:{hashlib.sha256(part1).hexdigest()}",
                },
            ],
        }
        catalog = {"models": [{"deviceIdentifier": "apple,j314s", "payloadDigest": f"sha256:{whole_sha}", "payloadArtifact": artifact}]}
        served = {
            artifact["parts"][0]["sourceURL"]: part0,
            artifact["parts"][1]["sourceURL"]: part1,
        }
        saved_open = release.open_url
        release.open_url = lambda url, timeout=60, headers=None: contextlib.closing(io.BytesIO(served[url]))
        self.addCleanup(setattr, release, "open_url", saved_open)
        out_file = self.directory / "downloaded.zip"
        digest, size = release.download_catalog_payload(catalog, out_file)
        self.assertEqual((digest, size), (whole_sha, len(whole)))
        self.assertEqual(out_file.read_bytes(), whole)

        # Transient Cloudflare 524 + Retry-After header must retry and honor Retry-After.
        served[artifact["parts"][1]["sourceURL"]] = part1
        sleeps = []
        attempts = {"count": 0}
        orig_sleep = release.time.sleep
        release.time.sleep = lambda secs: sleeps.append(secs)
        self.addCleanup(setattr, release.time, "sleep", orig_sleep)

        def flaky_open(url, timeout=60, headers=None):
            if url == artifact["parts"][1]["sourceURL"] and attempts["count"] == 0:
                attempts["count"] += 1
                raise urllib.error.HTTPError(url, 524, "A Timeout Occurred", {"Retry-After": "13"}, io.BytesIO(b""))
            return contextlib.closing(io.BytesIO(served[url]))

        release.open_url = flaky_open
        digest2, size2 = release.download_catalog_payload(catalog, out_file)
        self.assertEqual((digest2, size2), (whole_sha, len(whole)))
        self.assertEqual(sleeps, [13.0])

        # Tampered remote bytes must refuse.
        release.open_url = lambda url, timeout=60, headers=None: contextlib.closing(io.BytesIO(served[url]))
        served[artifact["parts"][1]["sourceURL"]] = b"X" * len(part1)
        with self.assertRaisesRegex(release.Refusal, "served sha256"):
            release.download_catalog_payload(catalog, out_file)

    def test_check_catalog_pipeline_pins_enforces_main_engine_and_installer(self):
        real_cfg = json.loads((release.ROOT / ".github" / "mac-release-pipeline.json").read_text())
        cfg = {
            "engine": real_cfg["engine"],
            "installer": {
                "minimumVersion": "2.3.17",
                "latestVersion": "2.4.2",
                "downloadURL": f"{release.identity()['INSTALLER_CATALOG_BASE']}/installer/2.4.2/"
                               f"{release.identity()['INSTALLER_FILE_STEM']}-2.4.2.dmg",
            },
        }
        cfg_path = self.directory / "plain-pipeline.json"
        cfg_path.write_text(json.dumps(cfg))
        eng = release.check_engine(release.pipeline_engine(cfg["engine"]))
        good_catalog = {
            "installer": cfg["installer"],
            "models": [{
                "deviceIdentifier": "apple,j314s",
                "engineVersion": eng["version"],
                "engineDigest": f"sha256:{eng['artifact']['sha256']}",
                "downstreamRevision": eng["downstreamRevision"],
                "asahiInstallerTag": eng["asahiInstallerTag"],
                "asahiInstallerRevision": eng["asahiInstallerRevision"],
                "asahiInstallerDataRevision": eng["asahiInstallerDataRevision"],
                "engineArtifact": {
                    "sourceURL": eng["artifact"]["url"],
                    "fileName": eng["artifact"]["fileName"],
                    "sizeBytes": eng["artifact"]["sizeBytes"],
                },
            }],
        }
        out = release.check_catalog_pipeline_pins(good_catalog, cfg_path)
        self.assertIn("pipeline_pins=verified", out)

        bad_installer = json.loads(json.dumps(good_catalog))
        bad_installer["installer"]["minimumVersion"] = "2.1.0"
        with self.assertRaisesRegex(release.Refusal, "installer block does not match"):
            release.check_catalog_pipeline_pins(bad_installer, cfg_path)

        bad_engine = json.loads(json.dumps(good_catalog))
        bad_engine["models"][0]["engineVersion"] = "v0.9.2-omarchy.other"
        with self.assertRaisesRegex(release.Refusal, "engine pin does not match"):
            release.check_catalog_pipeline_pins(bad_engine, cfg_path)

        # Passing an updated --engine-lock (simulating live main advancing while a run was in flight) must refuse.
        newer_lock = json.loads(release.SOURCE_LOCK.read_text())
        newer_lock["validation_artifact"]["sha256"] = "f" * 64
        lock_file = self.directory / "main-source-lock.json"
        lock_file.write_text(json.dumps(newer_lock))
        with self.assertRaisesRegex(release.Refusal, "engine pin does not match"):
            release.check_catalog_pipeline_pins(good_catalog, cfg_path, engine_lock_path=lock_file)

    def test_check_catalog_pipeline_pins_enforces_channel_minimum_versions(self):
        real_cfg = json.loads((release.ROOT / ".github" / "mac-release-pipeline.json").read_text())
        names = release.identity()
        cfg = {
            "engine": real_cfg["engine"],
            "installer": {
                "minimumVersion": "2.3.17",
                "latestVersion": "2.5.0",
                "downloadURL": f"{names['INSTALLER_CATALOG_BASE']}/installer/2.5.0/"
                               f"{names['INSTALLER_FILE_STEM']}-2.5.0.dmg",
            },
            "channelMinimumVersions": {"edge": "2.5.0", "rc": "2.4.1"},
        }
        cfg_file = self.directory / "channel-floor-pipeline.json"
        cfg_file.write_text(json.dumps(cfg))
        eng = release.check_engine(release.pipeline_engine(cfg["engine"]))

        def make_catalog(channel: str | None, minimum_version: str, schema_version: int = 4) -> dict:
            boards = release.supported_models.boards_for(channel) if channel else ["apple,j314s"]
            notes = release.supported_models.notes()
            minimums = release.supported_models.app_minimums()
            models = []
            for ident in boards:
                model = {
                    "deviceIdentifier": ident,
                    "status": "enabled",
                    "engineVersion": eng["version"],
                    "engineDigest": f"sha256:{eng['artifact']['sha256']}",
                    "downstreamRevision": eng["downstreamRevision"],
                    "asahiInstallerTag": eng["asahiInstallerTag"],
                    "asahiInstallerRevision": eng["asahiInstallerRevision"],
                    "asahiInstallerDataRevision": eng["asahiInstallerDataRevision"],
                    "engineArtifact": {
                        "sourceURL": eng["artifact"]["url"],
                        "fileName": eng["artifact"]["fileName"],
                        "sizeBytes": eng["artifact"]["sizeBytes"],
                    },
                }
                if schema_version >= 5 and ident in minimums:
                    model["minimumInstallerVersion"] = minimums[ident]
                if channel == "edge" and ident in notes:
                    model["previewNote"] = notes[ident]
                models.append(model)
            doc = {
                "schemaVersion": schema_version,
                "installer": {**cfg["installer"], "minimumVersion": minimum_version},
                "models": models,
            }
            if channel is not None:
                doc["channel"] = channel
            return doc

        # Edge requires 2.5.0, rc requires 2.4.1, and stable stays at 2.3.17 (both Schema 4 and Schema 5).
        for schema_version in (4, 5):
            with self.subTest(schema_version=schema_version):
                self.assertIn("pipeline_pins=verified", release.check_catalog_pipeline_pins(make_catalog("edge", "2.5.0", schema_version), cfg_file))
                self.assertIn("pipeline_pins=verified", release.check_catalog_pipeline_pins(make_catalog("rc", "2.4.1", schema_version), cfg_file))
                self.assertIn("pipeline_pins=verified", release.check_catalog_pipeline_pins(make_catalog("stable", "2.3.17", schema_version), cfg_file))

                with self.assertRaisesRegex(release.Refusal, "installer block does not match"):
                    release.check_catalog_pipeline_pins(make_catalog("edge", "2.3.17", schema_version), cfg_file)
                with self.assertRaisesRegex(release.Refusal, "installer block does not match"):
                    release.check_catalog_pipeline_pins(make_catalog("rc", "2.3.17", schema_version), cfg_file)
                with self.assertRaisesRegex(release.Refusal, "installer block does not match"):
                    release.check_catalog_pipeline_pins(make_catalog("stable", "2.5.0", schema_version), cfg_file)

        # A channel-less catalog cannot bypass channelMinimumVersions.
        with self.assertRaisesRegex(release.Refusal, "declares no channel"):
            release.check_catalog_pipeline_pins(make_catalog(None, "2.3.17"), cfg_file)

        # Empty channelMinimumVersions behaves like an unconfigured map.
        empty_cfg_file = self.directory / "empty-channel-floor-pipeline.json"
        empty_cfg_file.write_text(json.dumps({**cfg, "channelMinimumVersions": {}}))
        self.assertIn("pipeline_pins=verified", release.check_catalog_pipeline_pins(make_catalog("stable", "2.3.17"), empty_cfg_file))

    def test_pipeline_installer_and_check_channel_minimum_versions_validation(self):
        real_cfg = json.loads((release.ROOT / ".github" / "mac-release-pipeline.json").read_text())
        names = release.identity()
        cfg = {
            "engine": real_cfg["engine"],
            "installer": {
                "minimumVersion": "2.3.17",
                "latestVersion": "2.5.0",
                "downloadURL": f"{names['INSTALLER_CATALOG_BASE']}/installer/2.5.0/"
                               f"{names['INSTALLER_FILE_STEM']}-2.5.0.dmg",
            },
            "channelMinimumVersions": {"edge": "2.5.0", "rc": "2.4.1"},
        }
        engine = release.pipeline_engine(cfg["engine"])
        self.assertEqual(release.pipeline_installer(cfg, "edge", engine)["minimumVersion"], "2.5.0")
        self.assertEqual(release.pipeline_installer(cfg, "rc", engine)["minimumVersion"], "2.4.1")
        self.assertEqual(release.pipeline_installer(cfg, "stable", engine)["minimumVersion"], "2.3.17")
        self.assertEqual(release.pipeline_installer({**cfg, "channelMinimumVersions": {}}, "edge", engine)["minimumVersion"], "2.3.17")
        # Original config dict must not be mutated.
        self.assertEqual(cfg["installer"]["minimumVersion"], "2.3.17")

        for bad, pattern in (
            (None, "JSON object"),
            (["edge"], "JSON object"),
            ({"developer": "2.5.0"}, "unknown channel"),
            ({"edge": "2.4"}, "X.Y.Z"),
            ({"edge": 243}, "X.Y.Z"),
            ({"edge": True}, "X.Y.Z"),
            ({"edge": None}, "X.Y.Z"),
            ({"edge": "2.3.16"}, "older than installer.minimumVersion"),
            ({"edge": "2.5.1"}, "newer than installer.latestVersion"),
        ):
            with self.subTest(bad=bad), self.assertRaisesRegex(release.Refusal, pattern):
                release.pipeline_installer({**cfg, "channelMinimumVersions": bad}, "edge", engine)

        with self.assertRaisesRegex(release.Refusal, "unknown keys"):
            release.pipeline_installer({**cfg, "unexpected": 1}, "edge", engine)

        # check_mirrored_config validates channelMinimumVersions as well.
        mirrored_good = self.directory / "mirrored-good.json"
        mirrored_good.write_text(json.dumps(cfg))
        probed = []
        original_probe = release.probe_remote_url
        try:
            release.probe_remote_url = lambda url, label, expected_size=None, deadline=None: probed.append((label, url))
            release.check_mirrored_config(mirrored_good)
            self.assertEqual([label for label, _ in probed], ["engine", "installer", "installer.sha256"])

            mirrored_bad = self.directory / "mirrored-bad.json"
            mirrored_bad.write_text(json.dumps({**cfg, "channelMinimumVersions": {"edge": "2.5.1"}}))
            with self.assertRaisesRegex(release.Refusal, "newer than installer.latestVersion"):
                release.check_mirrored_config(mirrored_bad)
        finally:
            release.probe_remote_url = original_probe

    def test_allow_superseded_succeeds_only_on_edge_and_refuses_rc_or_stable(self):
        key, trust_root = generate_key(self.directory)
        scratch = self.directory / "scratch-superseded"
        p_file = self.directory / "p.json"
        e_file = self.directory / "e.json"
        m_file = self.directory / "m.json"
        ev_file = self.directory / "ev.json"
        i_file = self.directory / "i.json"
        p_file.write_text(json.dumps(payload_document()))
        e_file.write_text(json.dumps(engine_document()))
        m_file.write_text(json.dumps(artifact(IMAGE, "installer_data.json", METADATA)))
        ev_file.write_text(json.dumps(evidence_document()))
        i_file.write_text(json.dumps(installer_document()))
        # Publish sequence SEQUENCE to edge scratch host.
        res_new = subprocess.run(
            [sys.executable, str(SCRIPT), "prepare", "--channel", "edge",
             "--image", IMAGE,
             "--payload", str(p_file),
             "--engine", str(e_file),
             "--installer-data", str(m_file),
             "--evidence", str(ev_file),
             "--installer", str(i_file),
             "--now", NOW, "--sequence", str(SEQUENCE), "--out", str(self.directory / "new")],
            capture_output=True, text=True, check=True,
        )
        self.assertIn("superseded=false", res_new.stdout)
        sign_env = {**os.environ, "CATALOG_SIGNING_KEY": key}
        subprocess.run(
            [sys.executable, str(SCRIPT), "sign", "--key-env", "CATALOG_SIGNING_KEY",
             "--catalog", str(self.directory / "new" / "catalog-edge.json"),
             "--trust-root", str(trust_root), "--out", str(self.directory / "signed")],
            check=True, capture_output=True, env=sign_env,
        )
        subprocess.run(
            [sys.executable, str(SCRIPT), "publish", "--channel", "edge",
             "--envelope", str(self.directory / "signed" / "catalog-edge.signed.json"),
             "--host", f"scratch:{scratch}", "--trust-root", str(trust_root)],
            check=True, capture_output=True,
        )
        # Equal or older sequence with --allow-superseded on edge exits 0 with superseded=true.
        for seq in (SEQUENCE, SEQUENCE - 10):
            sup = subprocess.run(
                [sys.executable, str(SCRIPT), "prepare", "--channel", "edge",
                 "--image", IMAGE,
                 "--payload", str(p_file),
                 "--engine", str(e_file),
                 "--installer-data", str(m_file),
                 "--evidence", str(ev_file),
                 "--installer", str(i_file),
                 "--now", NOW, "--sequence", str(seq), "--check-live", "--allow-superseded",
                 "--host", f"scratch:{scratch}", "--trust-root", str(trust_root),
                 "--out", str(self.directory / f"sup-{seq}")],
                capture_output=True, text=True,
            )
            self.assertEqual(sup.returncode, 0, sup.stderr)
            self.assertIn("superseded=true", sup.stdout)
            self.assertFalse((self.directory / f"sup-{seq}" / "catalog-edge.json").exists())

        # During publish on edge, --allow-superseded exits 0 when strictly newer sequence is already live,
        # but still refuses an equal-sequence collision with different bytes.
        older_prep = subprocess.run(
            [sys.executable, str(SCRIPT), "prepare", "--channel", "edge",
             "--image", IMAGE, "--payload", str(p_file), "--engine", str(e_file),
             "--installer-data", str(m_file), "--evidence", str(ev_file),
             "--installer", str(i_file), "--now", NOW, "--sequence", str(SEQUENCE - 10),
             "--out", str(self.directory / "older-edge")],
            check=True, capture_output=True, text=True,
        )
        self.assertIn("superseded=false", older_prep.stdout)
        subprocess.run(
            [sys.executable, str(SCRIPT), "sign", "--key-env", "CATALOG_SIGNING_KEY",
             "--catalog", str(self.directory / "older-edge" / "catalog-edge.json"),
             "--trust-root", str(trust_root), "--out", str(self.directory / "signed-older-edge")],
            check=True, capture_output=True, env=sign_env,
        )
        sup_pub = subprocess.run(
            [sys.executable, str(SCRIPT), "publish", "--channel", "edge",
             "--envelope", str(self.directory / "signed-older-edge" / "catalog-edge.signed.json"),
             "--host", f"scratch:{scratch}", "--trust-root", str(trust_root), "--allow-superseded"],
            capture_output=True, text=True,
        )
        self.assertEqual(sup_pub.returncode, 0, sup_pub.stderr)
        self.assertIn("superseded=true", sup_pub.stdout)

        # On rc and stable, --allow-superseded must still refuse a non-advancing sequence.
        for ch, img, zip_name in (("rc", RC_IMAGE, RC_ZIP), ("stable", STABLE_IMAGE, STABLE_ZIP)):
            ch_payload = artifact(img, zip_name, PAYLOAD)
            ch_payload["parts"] = [
                artifact(img, f"{zip_name}.part{i:02d}", part) for i, part in enumerate(PAYLOAD_PARTS)
            ]
            ch_p = self.directory / f"p-{ch}.json"
            ch_m = self.directory / f"m-{ch}.json"
            ch_ev = self.directory / f"ev-{ch}.json"
            ch_p.write_text(json.dumps(ch_payload))
            ch_m.write_text(json.dumps(artifact(img, "installer_data.json", METADATA)))
            ch_ev.write_text(json.dumps({**evidence_document(), "image": img}))
            prep = subprocess.run(
                [sys.executable, str(SCRIPT), "prepare", "--channel", ch,
                 "--image", img, "--payload", str(ch_p), "--engine", str(e_file),
                 "--installer-data", str(ch_m), "--evidence", str(ch_ev),
                 "--installer", str(i_file), "--now", NOW, "--sequence", str(SEQUENCE),
                 "--out", str(self.directory / f"new-{ch}")],
                capture_output=True, text=True,
            )
            self.assertEqual(prep.returncode, 0, prep.stderr)
            subprocess.run(
                [sys.executable, str(SCRIPT), "sign", "--key-env", "CATALOG_SIGNING_KEY",
                 "--catalog", str(self.directory / f"new-{ch}" / f"catalog-{ch}.json"),
                 "--trust-root", str(trust_root), "--out", str(self.directory / f"signed-{ch}")],
                check=True, capture_output=True, env=sign_env,
            )
            subprocess.run(
                [sys.executable, str(SCRIPT), "publish", "--channel", ch,
                 "--envelope", str(self.directory / f"signed-{ch}" / f"catalog-{ch}.signed.json"),
                 "--host", f"scratch:{scratch}", "--trust-root", str(trust_root)],
                check=True, capture_output=True,
            )
            refused = subprocess.run(
                [sys.executable, str(SCRIPT), "prepare", "--channel", ch,
                 "--image", img, "--payload", str(ch_p), "--engine", str(e_file),
                 "--installer-data", str(ch_m), "--evidence", str(ch_ev),
                 "--installer", str(i_file), "--now", NOW, "--sequence", str(SEQUENCE),
                 "--check-live", "--allow-superseded",
                 "--host", f"scratch:{scratch}", "--trust-root", str(trust_root),
                 "--out", str(self.directory / f"refused-{ch}")],
                capture_output=True, text=True,
            )
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("does not follow the published", refused.stderr)


class RetryAndMirrorCheckTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp(prefix="omarchy-catalog-retry-"))
        self.addCleanup(shutil.rmtree, self.directory)
        orig_sleep = release.time.sleep
        release.time.sleep = lambda _s: None
        self.addCleanup(setattr, release.time, "sleep", orig_sleep)

    def test_remote_digest_retries_transient_502_and_resumes_but_fails_fast_on_404(self):
        data = b"catalog payload chunk " * 100
        calls = []

        class Response(io.BytesIO):
            def __init__(self, chunk: bytes, status: int):
                super().__init__(chunk)
                self.status = status

        def fake_open(url, timeout=60, headers=None, method="GET"):
            calls.append((url, headers))
            if len(calls) == 1:
                raise urllib.error.HTTPError(url, 502, "Bad Gateway", None, io.BytesIO(b""))
            if len(calls) == 2:
                return Response(data[:50], 200)
            if len(calls) == 3:
                raise urllib.error.HTTPError(url, 503, "Service Unavailable", None, io.BytesIO(b""))
            offset = int(headers["Range"].removeprefix("bytes=").removesuffix("-"))
            return Response(data[offset:], 206)

        catalog_base = release.identity()["INSTALLER_CATALOG_BASE"]
        with unittest.mock.patch.object(release, "open_url", side_effect=fake_open), \
                unittest.mock.patch("sys.stderr", io.StringIO()):
            digest, size = release.remote_digest(f"{catalog_base}/releases/x/a.zip", len(data))
        self.assertEqual((digest, size), (hashlib.sha256(data).hexdigest(), len(data)))
        self.assertEqual(len(calls), 4)

        not_found_calls = 0

        def fail_404(url, timeout=60, headers=None, method="GET"):
            nonlocal not_found_calls
            not_found_calls += 1
            raise urllib.error.HTTPError(url, 404, "Not Found", None, io.BytesIO(b""))

        with unittest.mock.patch.object(release, "open_url", side_effect=fail_404):
            with self.assertRaises(urllib.error.HTTPError):
                release.remote_digest(f"{catalog_base}/releases/x/missing.zip", 10)
        self.assertEqual(not_found_calls, 1)

    def test_check_mirrored_config_validates_engine_and_installer_urls(self):
        config_path = self.directory / "pipeline.json"
        real_config = json.loads((release.ROOT / ".github" / "mac-release-pipeline.json").read_text())
        config_path.write_text(json.dumps(real_config))
        engine = release.pipeline_engine(real_config["engine"])
        seen = []

        class HeadResp(io.BytesIO):
            def __init__(self, headers, body=b"", status=200):
                super().__init__(body)
                self.headers = headers
                self.status = status

        def ok_open(url, timeout=60, headers=None, method="GET"):
            seen.append((method, url))
            if url == engine["url"]:
                return HeadResp({"Content-Length": str(engine["sizeBytes"])})
            if method == "HEAD" and url.endswith(".dmg"):
                raise urllib.error.HTTPError(url, 405, "Method Not Allowed", None, io.BytesIO(b""))
            if url.endswith(".dmg"):
                return HeadResp({"Content-Range": "bytes 0-0/1024"}, body=b"x", status=206)
            return HeadResp({})

        with unittest.mock.patch.object(release, "open_url", side_effect=ok_open), \
                unittest.mock.patch("sys.stdout", io.StringIO()):
            release.check_mirrored_config(config_path)
        self.assertEqual(
            [url for _, url in seen],
            [engine["url"], real_config["installer"]["downloadURL"],
             real_config["installer"]["downloadURL"], f"{real_config['installer']['downloadURL']}.sha256"],
        )

        # Empty body or wrong Content-Range total on 405 fallback must refuse.
        def empty_405(url, timeout=60, headers=None, method="GET"):
            if method == "HEAD":
                raise urllib.error.HTTPError(url, 405, "Method Not Allowed", None, io.BytesIO(b""))
            return HeadResp({}, body=b"", status=206)

        with unittest.mock.patch.object(release, "open_url", side_effect=empty_405):
            with self.assertRaisesRegex(release.Refusal, "empty body on Range GET"):
                release.check_mirrored_config(config_path)

        def wrong_range_405(url, timeout=60, headers=None, method="GET"):
            if method == "HEAD":
                raise urllib.error.HTTPError(url, 405, "Method Not Allowed", None, io.BytesIO(b""))
            return HeadResp({"Content-Range": "bytes 0-0/999"}, body=b"x", status=206)

        with unittest.mock.patch.object(release, "open_url", side_effect=wrong_range_405):
            with self.assertRaisesRegex(release.Refusal, "reports Content-Length 999"):
                release.check_mirrored_config(config_path)

        # Missing or wrong-offset Content-Range on HTTP 206 must refuse.
        for bad_cr in ({}, {"Content-Range": f"bytes 5-5/{engine['sizeBytes']}"}):
            def bad_206(url, timeout=60, headers=None, method="GET", hdrs=bad_cr):
                if method == "HEAD":
                    raise urllib.error.HTTPError(url, 405, "Method Not Allowed", None, io.BytesIO(b""))
                return HeadResp(hdrs, body=b"x", status=206)
            with unittest.mock.patch.object(release, "open_url", side_effect=bad_206):
                with self.assertRaisesRegex(release.Refusal, "invalid Content-Range"):
                    release.check_mirrored_config(config_path)

        # Empty Content-Length 0 must refuse even for unpinned installer files.
        def empty_installer(url, timeout=60, headers=None, method="GET"):
            if url == engine["url"]:
                return HeadResp({"Content-Length": str(engine["sizeBytes"])})
            return HeadResp({"Content-Length": "0"})

        with unittest.mock.patch.object(release, "open_url", side_effect=empty_installer):
            with self.assertRaisesRegex(release.Refusal, "empty Content-Length 0"):
                release.check_mirrored_config(config_path)

        # Short download (fewer bytes than declared Content-Length) in read_url_bytes_with_retry retries.
        short_calls = 0

        def short_then_full(url, timeout=60, headers=None):
            nonlocal short_calls
            short_calls += 1
            if short_calls == 1:
                return HeadResp({"Content-Length": "10"}, body=b"abc", status=200)
            return HeadResp({"Content-Length": "10"}, body=b"0123456789", status=200)

        with unittest.mock.patch.object(release, "open_url", side_effect=short_then_full), \
                unittest.mock.patch.object(release.time, "sleep"), \
                unittest.mock.patch("sys.stderr", io.StringIO()):
            got = release.read_url_bytes_with_retry("https://example.invalid/cat.json", 1024)
        self.assertEqual(got, b"0123456789")
        self.assertEqual(short_calls, 2)

        # Cloudflare 524 is retried.
        self.assertIn(524, release.RETRYABLE_HTTP_STATUS)

        # --skip-engine probes only the installer DMG and .sha256 (for PRs bumping Engine/source-lock.json + pipeline config together).
        seen_skip = []

        def skip_open(url, timeout=60, headers=None, method="GET"):
            seen_skip.append(url)
            return HeadResp({"Content-Length": "1024"})

        with unittest.mock.patch.object(release, "open_url", side_effect=skip_open), \
                unittest.mock.patch("sys.stdout", io.StringIO()):
            release.check_mirrored_config(config_path, skip_engine=True)
        self.assertEqual(
            seen_skip,
            [real_config["installer"]["downloadURL"], f"{real_config['installer']['downloadURL']}.sha256"],
        )

        # Shared deadline across all 3 probes must bound total waiting time.
        clock = {"now": 1000.0}
        slept = []

        def fake_monotonic():
            return clock["now"]

        def fake_sleep(seconds):
            slept.append(seconds)
            clock["now"] += seconds

        def always_404(url, timeout=60, headers=None, method="GET"):
            raise urllib.error.HTTPError(url, 404, "Not Found", None, io.BytesIO(b""))

        with unittest.mock.patch.object(release, "open_url", side_effect=always_404), \
                unittest.mock.patch.object(release.time, "monotonic", side_effect=fake_monotonic), \
                unittest.mock.patch.object(release.time, "sleep", side_effect=fake_sleep), \
                unittest.mock.patch("sys.stderr", io.StringIO()):
            with self.assertRaisesRegex(release.Refusal, "answers HTTP 404; mirror it first"):
                release.check_mirrored_config(config_path, wait_seconds=45)
        self.assertLessEqual(sum(slept), 45.0)

        # 404 on engine must refuse clearly.
        def missing_engine(url, timeout=60, headers=None, method="GET"):
            raise urllib.error.HTTPError(url, 404, "Not Found", None, io.BytesIO(b""))

        with unittest.mock.patch.object(release, "open_url", side_effect=missing_engine):
            with self.assertRaisesRegex(release.Refusal, "answers HTTP 404; mirror it first"):
                release.check_mirrored_config(config_path)

        # Content-Length mismatch on engine must refuse.
        def wrong_size(url, timeout=60, headers=None, method="GET"):
            return HeadResp({"Content-Length": "123"})

        with unittest.mock.patch.object(release, "open_url", side_effect=wrong_size):
            with self.assertRaisesRegex(release.Refusal, "reports Content-Length 123"):
                release.check_mirrored_config(config_path)

    def test_read_back_does_not_multiply_retries_on_real_hosts(self):
        gh_host = release.GitHubReleaseHost("omacom/omarchy-mac-installer")
        calls = 0

        def always_502(url, timeout=60, headers=None):
            nonlocal calls
            calls += 1
            raise urllib.error.HTTPError(url, 502, "Bad Gateway", None, io.BytesIO(b""))

        with unittest.mock.patch.object(release, "open_url", side_effect=always_502), \
                unittest.mock.patch("sys.stderr", io.StringIO()):
            with self.assertRaisesRegex(release.Refusal, "does not serve the catalog just published"):
                release.read_back(gh_host, "stable", b"expected", sleep=lambda _s: None)
        # Exactly 1 + len(READBACK_DELAYS) = 15 attempts, NEVER 15 * 5 = 75!
        self.assertEqual(calls, 1 + len(release.READBACK_DELAYS))

    def test_github_release_host_retries_transient_502_and_cleans_starter_asset(self):
        host = release.GitHubReleaseHost("omacom/omarchy-mac-installer")
        responses = iter([
            subprocess.CompletedProcess(["gh"], 1, "", "HTTP 502: Bad Gateway"),
            subprocess.CompletedProcess(["gh"], 0, json.dumps({"tag_name": "catalog-stable", "assets": []}), ""),
        ])
        with unittest.mock.patch("subprocess.run", side_effect=lambda *a, **k: next(responses)), \
                unittest.mock.patch("sys.stderr", io.StringIO()):
            found = host.release("catalog-stable")
        self.assertEqual(found["tag_name"], "catalog-stable")

        # 502 upload that leaves a broken `starter` asset cleans only that asset and retries.
        env_path = self.directory / "cat.signed.json"
        env_path.write_bytes(b"signed")
        tag = "catalog-stable"
        staged = "catalog-stable.signed.json.next"
        state = {"assets": [], "upload_calls": 0, "deleted_ids": []}

        def fake_run(cmd, **kwargs):
            if cmd[:2] == ["gh", "api"] and f"releases/tags/{tag}" in cmd[2]:
                return subprocess.CompletedProcess(
                    cmd, 0, json.dumps({"tag_name": tag, "draft": False, "prerelease": True, "assets": list(state["assets"])}), ""
                )
            if cmd[:3] == ["gh", "release", "upload"]:
                state["upload_calls"] += 1
                if state["upload_calls"] == 1:
                    state["assets"].append({"id": 77, "name": staged, "state": "starter"})
                    return subprocess.CompletedProcess(cmd, 1, "", "HTTP 502: Bad Gateway")
                state["assets"].append({"id": 88, "name": staged, "state": "uploaded"})
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd[:4] == ["gh", "api", "-X", "DELETE"]:
                asset_id = int(cmd[4].rsplit("/", 1)[1])
                state["deleted_ids"].append(asset_id)
                state["assets"] = [a for a in state["assets"] if a["id"] != asset_id]
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd[:4] == ["gh", "api", "-X", "PATCH"]:
                return subprocess.CompletedProcess(cmd, 0, "", "")
            raise AssertionError(f"unexpected gh call: {cmd}")

        with unittest.mock.patch("subprocess.run", side_effect=fake_run), \
                unittest.mock.patch("sys.stderr", io.StringIO()):
            host.publish("stable", env_path)
        self.assertEqual(state["upload_calls"], 2)
        self.assertEqual(state["deleted_ids"], [77])

        # Lost HTTP response after GitHub already stored exact .next asset recovers without leaving .next stuck.
        env_bytes = env_path.read_bytes()
        env_sha = f"sha256:{hashlib.sha256(env_bytes).hexdigest()}"
        lost_state = {"assets": [], "upload_calls": 0, "patched": False}

        def fake_lost_response(cmd, **kwargs):
            if cmd[:2] == ["gh", "api"] and f"releases/tags/{tag}" in cmd[2]:
                return subprocess.CompletedProcess(
                    cmd, 0, json.dumps({"tag_name": tag, "draft": False, "prerelease": True, "assets": list(lost_state["assets"])}), ""
                )
            if cmd[:3] == ["gh", "release", "upload"]:
                lost_state["upload_calls"] += 1
                lost_state["assets"].append({"id": 99, "name": staged, "state": "uploaded", "size": len(env_bytes), "digest": env_sha})
                return subprocess.CompletedProcess(cmd, 1, "", "HTTP 502: Bad Gateway")
            if cmd[:4] == ["gh", "api", "-X", "PATCH"]:
                lost_state["patched"] = True
                return subprocess.CompletedProcess(cmd, 0, "", "")
            raise AssertionError(f"unexpected gh call: {cmd}")

        with unittest.mock.patch("subprocess.run", side_effect=fake_lost_response), \
                unittest.mock.patch("sys.stderr", io.StringIO()):
            host.publish("stable", env_path)
        self.assertEqual(lost_state["upload_calls"], 1)
        self.assertTrue(lost_state["patched"])

        for digest in (None, "sha256:" + "0" * 64):
            lost_state = {"assets": [], "upload_calls": 0, "patched": False}
            env_sha = digest
            with self.subTest(digest=digest), unittest.mock.patch("subprocess.run", side_effect=fake_lost_response):
                with self.assertRaisesRegex(release.Refusal, "staged"):
                    host.publish("stable", env_path)
                self.assertFalse(lost_state["patched"])


if __name__ == "__main__":
    unittest.main()
