# SPDX-License-Identifier: MIT
"""Existing-install detection and the replace candidate contract."""

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import sys
import tempfile
import unittest


class FakeOSInstaller:
    def __init__(self, dutil, data, template):
        self.min_recommended_size = template["minimum_size"]
        self.name = template.get("default_os_name", "Omarchy")


sys.modules.setdefault(
    "osinstall", SimpleNamespace(OSInstaller=FakeOSInstaller)
)
sys.modules.setdefault(
    "util",
    SimpleNamespace(
        align_down=lambda value, alignment: value // alignment * alignment
    ),
)
sys.modules.setdefault("stub", SimpleNamespace(StubInstaller=object))
sys.modules.setdefault(
    "asahi_firmware", SimpleNamespace(core=SimpleNamespace(FWPackage=object))
)
sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "src"),
)

import omarchy_asahi  # noqa: E402
import omarchy_execution  # noqa: E402
import omarchy_stage1  # noqa: E402
from omarchy_contract import ContractError, Journal, normalized_inventory  # noqa: E402
from omarchy_planner import (  # noqa: E402
    PlanningError,
    collect_existing_installs,
    collect_inventory,
    emit_plan,
    replace_identity_digest,
)


GIB = 1024**3
MIB = 1024**2
STUB_SIZE = 2 * GIB
ALIGN = MIB


def part(name, offset, size, *, type=None, label=None, uuid=None, free=False,
         os=None, container=None, info=None):
    return SimpleNamespace(
        name=name,
        offset=offset,
        size=size,
        type=type,
        label=label,
        uuid=uuid,
        free=free,
        os=os,
        container=container,
        info=info or {},
    )


def stub_os(label="Omarchy", vgid="VGID-1"):
    return SimpleNamespace(stub=True, label=label, vgid=vgid)


def existing_install_parts(start=500 * GIB):
    stub_part = part(
        "disk0s3", start, 5 * MIB * 100,  # 500 MiB stub store
        type="Apple_APFS", uuid="UUID-STUB",
        os=[stub_os()],
        container={"ContainerReference": "disk4"},
    )
    # As diskutil reports a real ESP: type EFI, no APFS label, the FAT volume
    # name only in the raw record (the label field is filled for APFS only).
    esp = part(
        "disk0s4", stub_part.offset + stub_part.size, 500 * MIB,
        type="EFI", uuid="UUID-ESP", info={"VolumeName": "EFI - OMARC"},
    )
    boot = part(
        "disk0s5", esp.offset + esp.size, 2 * GIB,
        type="Linux Filesystem", uuid="UUID-BOOT",
    )
    root = part(
        "disk0s6", boot.offset + boot.size, 120 * GIB,
        type="Linux Filesystem", uuid="UUID-ROOT",
    )
    return [stub_part, esp, boot, root]


class FakeInstaller:
    def __init__(self, parts):
        self.data = {
            "os_list": [
                {
                    "omarchy_target": "apple-silicon-full-os",
                    "minimum_size": 64 * GIB,
                    "default_os_name": "Omarchy",
                }
            ]
        }
        self.dutil = object()
        self.sys_disk = "disk0"
        self.parts = parts

    def get_resize_bounds(self, unused):
        return {
            "available_bytes": 0,
            "minimum_size_bytes": 1,
        }


class DetectionTests(unittest.TestCase):
    def test_complete_existing_install_becomes_a_replace_candidate(self):
        members = existing_install_parts()
        installer = FakeInstaller(members)
        inventory = collect_inventory(installer, [], [], STUB_SIZE, ALIGN)
        replace = [
            candidate
            for candidate in inventory["candidates"]
            if candidate["kind"] == "replace"
        ]
        self.assertEqual(len(replace), 1)
        candidate = replace[0]
        span = members[-1].offset + members[-1].size - members[0].offset
        self.assertEqual(candidate["source_identifier"], "disk0s3")
        self.assertEqual(candidate["offset_bytes"], members[0].offset)
        self.assertEqual(candidate["length_bytes"], span // ALIGN * ALIGN)
        self.assertEqual(candidate["minimum_container_bytes"], 0)
        self.assertEqual(
            candidate["minimum_install_bytes"], STUB_SIZE + 64 * GIB
        )
        self.assertEqual(
            candidate["identity_digest"],
            replace_identity_digest(members, "Omarchy", "VGID-1"),
        )

    def test_adjacent_free_rows_are_absorbed_into_the_extent(self):
        members = existing_install_parts()
        leading = part(
            "disk0s2", members[0].offset - 64 * MIB, 64 * MIB, free=True
        )
        trailing = part(
            "disk0s6",
            members[-1].offset + members[-1].size,
            32 * MIB,
            free=True,
        )
        installer = FakeInstaller([leading, *members, trailing])
        candidates = collect_existing_installs(
            installer, "Omarchy", STUB_SIZE, ALIGN
        )
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0]["offset_bytes"], leading.offset)
        self.assertEqual(
            candidates[0]["length_bytes"],
            trailing.offset + trailing.size - leading.offset,
        )

    def test_partial_or_mislabeled_groups_are_never_offered(self):
        members = existing_install_parts()

        wrong_esp = [SimpleNamespace(**vars(item)) for item in members]
        wrong_esp[1].label = "EFI"
        self.assertEqual(
            collect_existing_installs(
                FakeInstaller(wrong_esp), "Omarchy", STUB_SIZE, ALIGN
            ),
            [],
        )

        truncated = members[:3]
        self.assertEqual(
            collect_existing_installs(
                FakeInstaller(truncated), "Omarchy", STUB_SIZE, ALIGN
            ),
            [],
        )

        missing_uuid = [SimpleNamespace(**vars(item)) for item in members]
        missing_uuid[2].uuid = None
        self.assertEqual(
            collect_existing_installs(
                FakeInstaller(missing_uuid), "Omarchy", STUB_SIZE, ALIGN
            ),
            [],
        )

        wrong_label = [SimpleNamespace(**vars(item)) for item in members]
        wrong_label[0].os = [stub_os(label="Asahi Linux")]
        self.assertEqual(
            collect_existing_installs(
                FakeInstaller(wrong_label), "Omarchy", STUB_SIZE, ALIGN
            ),
            [],
        )

        no_name = collect_existing_installs(
            FakeInstaller(members), None, STUB_SIZE, ALIGN
        )
        self.assertEqual(no_name, [])

    def test_two_installs_yield_two_candidates(self):
        first = existing_install_parts(start=500 * GIB)
        second = existing_install_parts(start=700 * GIB)
        for index, item in enumerate(second):
            item.name = f"disk0s{7 + index}"
            item.uuid += "-B"
        installer = FakeInstaller(first + second)
        candidates = collect_existing_installs(
            installer, "Omarchy", STUB_SIZE, ALIGN
        )
        self.assertEqual(
            [candidate["source_identifier"] for candidate in candidates],
            ["disk0s3", "disk0s7"],
        )
        self.assertNotEqual(
            candidates[0]["identity_digest"],
            candidates[1]["identity_digest"],
        )


class NumberedCopyTests(unittest.TestCase):
    def test_install_labels_are_the_base_name_or_a_numbered_copy(self):
        from omarchy_planner import is_install_label

        for label in ("Omarchy", "Omarchy 2", "Omarchy 3", "Omarchy 10"):
            self.assertTrue(is_install_label(label, "Omarchy"), label)
        for label in (
            "Omarchy 1", "Omarchy 0", "Omarchy 02", "Omarchy  2",
            "Omarchy2", "Omarchy Dev", "Omarchy 2 - Data", "omarchy",
            "Omarchy \u0662", "Asahi Linux", "", None,
        ):
            self.assertFalse(is_install_label(label, "Omarchy"), label)
        self.assertFalse(is_install_label("Omarchy", None))

    def test_next_install_name_skips_every_name_in_use(self):
        from omarchy_planner import next_install_name

        def with_labels(*labels):
            return [part(f"disk0s{index}", 0, 1, os=[stub_os(label)])
                    for index, label in enumerate(labels)]

        self.assertEqual(next_install_name([], "Omarchy"), "Omarchy")
        self.assertEqual(
            next_install_name(with_labels("Macintosh HD"), "Omarchy"),
            "Omarchy",
        )
        self.assertEqual(
            next_install_name(with_labels("Omarchy"), "Omarchy"), "Omarchy 2"
        )
        self.assertEqual(
            next_install_name(with_labels("Omarchy", "Omarchy 2"), "Omarchy"),
            "Omarchy 3",
        )
        self.assertEqual(
            next_install_name(with_labels("Omarchy 2"), "Omarchy"), "Omarchy"
        )
        self.assertEqual(
            next_install_name(with_labels("Omarchy", "Omarchy 3"), "Omarchy"),
            "Omarchy 2",
        )
        # A partition label alone (no stub OS record yet) still counts.
        self.assertEqual(
            next_install_name([part("disk0s3", 0, 1, label="Omarchy")],
                              "Omarchy"),
            "Omarchy 2",
        )

    def test_a_numbered_copy_is_detected_next_to_the_first(self):
        first = existing_install_parts(start=500 * GIB)
        second = existing_install_parts(start=700 * GIB)
        for index, item in enumerate(second):
            item.name = f"disk0s{7 + index}"
            item.uuid += "-B"
        second[0].os = [stub_os(label="Omarchy 2", vgid="VGID-2")]
        installer = FakeInstaller(first + second)
        candidates = collect_existing_installs(
            installer, "Omarchy", STUB_SIZE, ALIGN
        )
        self.assertEqual(
            [candidate["source_identifier"] for candidate in candidates],
            ["disk0s3", "disk0s7"],
        )
        self.assertEqual(
            candidates[0]["identity_digest"],
            replace_identity_digest(first, "Omarchy", "VGID-1"),
        )
        self.assertEqual(
            candidates[1]["identity_digest"],
            replace_identity_digest(second, "Omarchy 2", "VGID-2"),
        )
        self.assertEqual(
            [candidate["install_name"] for candidate in candidates],
            ["Omarchy", "Omarchy 2"],
        )

    def test_the_inventory_names_each_install_so_the_app_can_name_the_next(self):
        # The app's OmarchyInstallName.next (Swift) must agree with
        # next_install_name over the names the inventory reports, including
        # two installs that share a name.
        from omarchy_planner import next_install_name

        cases = {
            ("Omarchy",): "Omarchy 2",
            ("Omarchy", "Omarchy"): "Omarchy 2",
            ("Omarchy 2",): "Omarchy",
            ("Omarchy", "Omarchy 3"): "Omarchy 2",
        }
        for labels, expected in cases.items():
            with self.subTest(labels=labels):
                parts = []
                for index, label in enumerate(labels):
                    members = existing_install_parts(start=(500 + 200 * index) * GIB)
                    for offset, item in enumerate(members):
                        item.name = f"disk0s{3 + 4 * index + offset}"
                        item.uuid += f"-{index}"
                    members[0].os = [stub_os(label=label, vgid=f"VGID-{index}")]
                    parts.extend(members)
                installer = FakeInstaller(parts)
                inventory = collect_inventory(installer, [], [], STUB_SIZE, ALIGN)
                names = [candidate["install_name"] for candidate in inventory["candidates"]
                         if candidate["kind"] == "replace"]
                self.assertEqual(sorted(names), sorted(labels))
                self.assertEqual(next_install_name(installer.parts, "Omarchy"), expected)
                self.assertEqual(inventory["new_install_name"], expected)
                normalized = normalized_inventory(
                    inventory["system_store_identifier"], inventory["candidates"],
                    inventory["new_install_name"])
                self.assertEqual(sorted(candidate["install_name"] for candidate in normalized["candidates"]),
                                 sorted(labels))
                self.assertEqual(normalized["new_install_name"], expected)

    def test_the_inventory_reports_the_new_name_over_every_label(self):
        # The engine, not the app, names the new copy: a leftover stub or an
        # unrelated volume holding "Omarchy 2" is no complete install, so the
        # replace candidates alone would say "Omarchy 2"; the engine makes
        # "Omarchy 3" and the inventory says so.
        complete = existing_install_parts(start=500 * GIB)
        leftover_stub = part(
            "disk0s7", 700 * GIB, 500 * MIB, type="Apple_APFS",
            uuid="UUID-LEFTOVER", os=[stub_os(label="Omarchy 2", vgid="VGID-2")],
            container={"ContainerReference": "disk5"},
        )
        unrelated_volume = part(
            "disk0s7", 700 * GIB, 50 * GIB, type="Apple_APFS",
            uuid="UUID-DATA", label="Omarchy 2",
        )
        for extra in (leftover_stub, unrelated_volume):
            with self.subTest(extra=extra.uuid):
                installer = FakeInstaller(complete + [extra])
                inventory = collect_inventory(installer, [], [], STUB_SIZE, ALIGN)
                self.assertEqual(
                    [candidate.get("install_name") for candidate in inventory["candidates"]
                     if candidate["kind"] == "replace"],
                    ["Omarchy"],
                )
                self.assertEqual(inventory["new_install_name"], "Omarchy 3")
        self.assertEqual(
            collect_inventory(FakeInstaller([]), [], [], STUB_SIZE, ALIGN)["new_install_name"],
            "Omarchy",
        )

    def test_lookalike_labels_are_not_detected(self):
        for label in ("Omarchy 02", "Omarchy 1", "Omarchy Dev", "Omarchy2"):
            members = existing_install_parts()
            members[0].os = [stub_os(label=label)]
            self.assertEqual(
                collect_existing_installs(
                    FakeInstaller(members), "Omarchy", STUB_SIZE, ALIGN
                ),
                [],
                label,
            )


class ReplacePlanTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.journal = Journal(str(self.root / "engine.jsonl"))
        self.journal.inspection("apple,j314s", "supported")
        self.installer = FakeInstaller(existing_install_parts())
        inventory = collect_inventory(self.installer, [], [], STUB_SIZE, ALIGN)
        self.journal.inventory(
            inventory["system_store_identifier"], inventory["candidates"]
        )
        self.candidate = self.journal.inventory_payload["candidates"][0]

    def tearDown(self):
        self.temporary.cleanup()

    def _write(self, name, value):
        path = self.root / name
        path.write_text(
            json.dumps(value, separators=(",", ":"), sort_keys=True),
            encoding="utf-8",
        )
        path.chmod(0o400)
        return path

    def _plan(self, requested):
        request = self._write(
            f"request-{requested}.json",
            {
                "schema_version": 1,
                "layout_digest": self.journal.inventory_payload[
                    "layout_digest"
                ],
                "candidate_kind": "replace",
                "source_identifier": "disk0s3",
                "requested_length_bytes": requested,
            },
        )
        identity = self._write(
            f"identity-{requested}.json",
            {
                "schema_version": 1,
                "engine_version": "v0.9.0-omarchy.7",
                "engine_digest": "sha256:" + "1" * 64,
                "metadata_digest": "sha256:" + "2" * 64,
                "payload_digest": "sha256:" + "3" * 64,
            },
        )
        return emit_plan(
            self.journal,
            str(request),
            str(identity),
            "apple,j314s",
            ALIGN,
        )

    def test_replace_plan_uses_the_exact_extent_and_full_human_steps(self):
        digest = self._plan(self.candidate["length_bytes"])
        plan = self.journal.plan_payload
        self.assertEqual(plan["plan_digest"], digest)
        self.assertEqual(plan["candidate_kind"], "replace")
        self.assertEqual(plan["offset_bytes"], self.candidate["offset_bytes"])
        self.assertEqual(plan["length_bytes"], self.candidate["length_bytes"])
        self.assertNotIn("repair_manifest_digest", plan)
        self.assertEqual(
            plan["required_human_steps"],
            ["enterOneTrueRecovery", "authenticateMachineOwner"],
        )

    def test_replace_plan_rejects_a_shrunken_extent(self):
        with self.assertRaisesRegex(
            ContractError, "replace requires the exact existing extent"
        ):
            self._plan(self.candidate["length_bytes"] - ALIGN)

    def test_replace_identity_binds_the_layout_digest(self):
        altered = dict(self.candidate)
        altered["identity_digest"] = "sha256:" + "f" * 64
        from omarchy_contract import normalized_inventory

        original = normalized_inventory("disk0", [self.candidate])
        forged = normalized_inventory("disk0", [altered])
        self.assertNotEqual(
            original["layout_digest"], forged["layout_digest"]
        )


class ReplaceAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        installer = FakeInstaller(existing_install_parts())
        inventory = collect_inventory(installer, [], [], STUB_SIZE, ALIGN)
        from omarchy_contract import normalized_inventory

        self.inventory = normalized_inventory(
            inventory["system_store_identifier"], inventory["candidates"]
        )
        self.candidate = self.inventory["candidates"][0]

    def tearDown(self):
        self.temporary.cleanup()

    def _write(self, name, value):
        path = self.root / name
        path.write_text(
            json.dumps(value, separators=(",", ":"), sort_keys=True),
            encoding="utf-8",
        )
        path.chmod(0o400)
        return str(path)

    def _admit(self, *, requested=None, operation="install"):
        requested = (
            self.candidate["length_bytes"] if requested is None else requested
        )
        request = {
            "format": 1,
            "operation": operation,
            "plan_digest": "",
            "device_identifier": "apple,j314s",
            "store_identifier": "disk0",
            "layout_digest": self.inventory["layout_digest"],
            "candidate_kind": "replace",
            "source_identifier": "disk0s3",
            "offset_bytes": self.candidate["offset_bytes"],
            "length_bytes": requested,
            "engine_version": "v0.9.0-omarchy.7",
            "required_human_steps": [
                "enterOneTrueRecovery",
                "authenticateMachineOwner",
            ],
        }
        identity = {
            "format": 1,
            "binding_digest": "sha256:" + "a" * 64,
            "trust_root_fingerprint": "sha256:" + "b" * 64,
            "catalog_sequence": 1_787_910_668,
            "catalog_payload_digest": "sha256:" + "c" * 64,
            "plan_digest": "",
            "engine_digest": "sha256:" + "1" * 64,
            "metadata_digest": "sha256:" + "2" * 64,
            "payload_digest": "sha256:" + "3" * 64,
        }
        if operation == "install":
            digest = omarchy_execution._canonical_plan_digest(
                request, identity
            )
        else:
            digest = "0" * 64
        request["plan_digest"] = digest
        identity["plan_digest"] = digest
        return omarchy_execution.admit_execution(
            request_path=self._write("request.json", request),
            identity_path=self._write("identity.json", identity),
            live_inventory=self.inventory,
            expected_binding_digest=identity["binding_digest"],
            expected_plan_digest=digest,
        )

    def test_replace_admits_under_the_install_operation(self):
        plan = self._admit()
        self.assertEqual(plan.operation, "install")
        self.assertEqual(plan.candidate_kind, "replace")
        self.assertEqual(
            plan.candidate_identity_digest,
            self.candidate["identity_digest"],
        )
        self.assertIsNone(plan.repair_manifest_digest)

    def test_replace_rejects_a_changed_extent(self):
        with self.assertRaisesRegex(
            omarchy_execution.ExecutionAdmissionError,
            "approved extent changed",
        ):
            self._admit(requested=self.candidate["length_bytes"] - ALIGN)

    def test_replace_rejects_the_repair_operation(self):
        with self.assertRaisesRegex(
            omarchy_execution.ExecutionAdmissionError,
            "unexpected identity fields|invalid request",
        ):
            self._admit(operation="repair-installed-system")


class ReplaceStageSequenceTests(unittest.TestCase):
    def _plan(self, kind):
        return SimpleNamespace(candidate_kind=kind, plan_digest="0" * 64)

    def _journal(self):
        journal = SimpleNamespace(
            plan_digest="0" * 64,
            completion_outcome=None,
            events=set(),
            checkpoints={},
            recorded=[],
        )

        def has_event(name):
            return name in journal.events

        def event(name):
            journal.events.add(name)
            journal.recorded.append(("event", name))

        def checkpoint(identifier, phase, evidence):
            journal.checkpoints[identifier] = phase
            journal.recorded.append(("checkpoint", identifier))

        def completion(outcome):
            journal.completion_outcome = outcome
            journal.recorded.append(("completion", outcome))

        journal.has_event = has_event
        journal.event = event
        journal.checkpoint = checkpoint
        journal.completion = completion
        return journal

    def test_replace_runs_removal_before_every_other_stage(self):
        calls = []

        class Adapter:
            def remove_existing_install(self, plan):
                calls.append("remove_existing_install")
                return b"removed"

            def prepare_target(self, plan):
                calls.append("prepare_target")
                return b"prepared"

            def install_stub_and_esp(self, plan):
                calls.append("install_stub_and_esp")
                return b"installed"

            def prepare_recovery_handoff(self, plan):
                calls.append("prepare_recovery_handoff")
                return b"handoff"

        outcome = omarchy_stage1.run_stage1(
            self._plan("replace"), self._journal(), Adapter()
        )
        self.assertEqual(outcome, "awaiting_recovery")
        self.assertEqual(
            calls,
            [
                "remove_existing_install",
                "prepare_target",
                "install_stub_and_esp",
                "prepare_recovery_handoff",
            ],
        )

    def test_free_plans_never_touch_the_removal_stage(self):
        calls = []

        class Adapter:
            def remove_existing_install(self, plan):
                calls.append("remove_existing_install")
                return b"removed"

            def prepare_target(self, plan):
                calls.append("prepare_target")
                return b"prepared"

            def install_stub_and_esp(self, plan):
                calls.append("install_stub_and_esp")
                return b"installed"

            def prepare_recovery_handoff(self, plan):
                calls.append("prepare_recovery_handoff")
                return b"handoff"

        omarchy_stage1.run_stage1(
            self._plan("free"), self._journal(), Adapter()
        )
        self.assertNotIn("remove_existing_install", calls)

    def test_interrupted_removal_is_ambiguous_and_never_replayed(self):
        journal = self._journal()
        journal.events.add("existing_removal_started")
        with self.assertRaises(omarchy_stage1.AmbiguousMutationState):
            omarchy_stage1.validate_stage1_resume(
                self._plan("replace"), journal
            )


class RemoveExistingInstallTests(unittest.TestCase):
    def _adapter_and_plan(self, label="Omarchy"):
        members = existing_install_parts()
        members[0].os = [stub_os(label=label)]
        installer = FakeInstaller(members)
        actions = []

        class FakeDutil:
            def action(self, *args, verbose=False):
                actions.append(args)

            def get_info(self):
                pass

            def get_partitions(self, disk):
                span_start = members[0].offset
                span_end = members[-1].offset + members[-1].size
                return [
                    part(
                        "disk0s2",
                        span_start,
                        span_end - span_start,
                        free=True,
                    )
                ]

        installer.dutil = FakeDutil()
        installer.check_cur_os = lambda: None
        adapter = omarchy_asahi.AsahiStage1Adapter(
            installer=installer,
            metadata_path="unused",
            payload_path="unused",
            stub_size=STUB_SIZE,
        )
        adapter.preflight_complete = True
        adapter.template = installer.data["os_list"][0]
        span = members[-1].offset + members[-1].size - members[0].offset
        plan = SimpleNamespace(
            candidate_kind="replace",
            source_identifier="disk0s3",
            offset_bytes=members[0].offset,
            length_bytes=span // ALIGN * ALIGN,
            minimum_install_bytes=STUB_SIZE + 64 * GIB,
            candidate_identity_digest=replace_identity_digest(
                members, label, "VGID-1"
            ),
            plan_digest="d" * 64,
        )
        return adapter, plan, actions, members

    def test_removal_recognizes_a_numbered_side_by_side_copy(self):
        adapter, plan, actions, _ = self._adapter_and_plan(label="Omarchy 2")
        adapter.remove_existing_install(plan)
        self.assertEqual(actions[0], ("apfs", "deleteContainer", "disk4"))

    def test_removal_binds_the_numbered_label_into_the_identity(self):
        adapter, plan, actions, members = self._adapter_and_plan(
            label="Omarchy 2"
        )
        plan.candidate_identity_digest = replace_identity_digest(
            members, "Omarchy", "VGID-1"
        )
        with self.assertRaises(omarchy_asahi.AsahiAdapterError):
            adapter.remove_existing_install(plan)
        self.assertEqual(actions, [])

    def test_removal_erases_by_uuid_and_verifies_the_freed_extent(self):
        adapter, plan, actions, members = self._adapter_and_plan()
        evidence = json.loads(adapter.remove_existing_install(plan))
        self.assertEqual(
            actions[0], ("apfs", "deleteContainer", "disk4")
        )
        erased = [action[3] for action in actions[1:]]
        self.assertEqual(
            erased, ["UUID-ROOT", "UUID-BOOT", "UUID-ESP"]
        )
        self.assertEqual(evidence["plan_digest"], plan.plan_digest)
        self.assertEqual(len(evidence["removed"]), 4)
        self.assertEqual(
            evidence["free_offset_bytes"], members[0].offset
        )

    def test_container_conversion_uses_the_new_hfs_identity(self):
        adapter, plan, actions, members = self._adapter_and_plan()
        get_free = adapter.installer.dutil.get_partitions
        calls = []

        def partitions(disk):
            calls.append(disk)
            if len(calls) == 1:
                return [part("disk0s3", members[0].offset, members[0].size,
                             type="Apple_HFS", uuid="NEW-HFS-UUID")]
            return get_free(disk)

        adapter.installer.dutil.get_partitions = partitions
        adapter.remove_existing_install(plan)
        self.assertIn(("eraseVolume", "free", "none", "NEW-HFS-UUID"), actions)
        self.assertNotIn(("eraseVolume", "free", "none", "UUID-STUB"), actions)

    def test_container_conversion_refuses_an_unexpected_remaining_partition(self):
        adapter, plan, actions, members = self._adapter_and_plan()
        adapter.installer.dutil.get_partitions = lambda disk: [
            part("disk0s3", members[0].offset, members[0].size,
                 type="Apple_APFS", uuid="UNEXPECTED")]
        with self.assertRaisesRegex(omarchy_asahi.AsahiAdapterError,
                                    "unexpected partition"):
            adapter.remove_existing_install(plan)
        self.assertNotIn(("eraseVolume", "free", "none", "UNEXPECTED"), actions)

    def test_rejected_container_deletion_preserves_linux_and_esp(self):
        adapter, plan, actions, members = self._adapter_and_plan()
        def rejected(*args, **kwargs):
            actions.append(args)
            raise RuntimeError("container deletion refused")
        adapter.installer.dutil.action = rejected
        with self.assertRaisesRegex(RuntimeError, "deletion refused"):
            adapter.remove_existing_install(plan)
        self.assertEqual(actions, [("apfs", "deleteContainer", "disk4")])

    def test_removal_refuses_a_drifted_identity(self):
        adapter, plan, actions, members = self._adapter_and_plan()
        members[3].uuid = "UUID-ROOT-CHANGED"
        with self.assertRaisesRegex(
            omarchy_asahi.AsahiAdapterError,
            "approved existing install changed",
        ):
            adapter.remove_existing_install(plan)
        self.assertEqual(actions, [])

    def test_removal_refuses_non_replace_plans(self):
        adapter, plan, actions, unused = self._adapter_and_plan()
        plan.candidate_kind = "free"
        with self.assertRaisesRegex(
            omarchy_asahi.AsahiAdapterError,
            "removal requires a replace candidate",
        ):
            adapter.remove_existing_install(plan)
        self.assertEqual(actions, [])


class DifferentlyNamedPayloadTests(unittest.TestCase):
    """A payload whose default_os_name differs from the engine bundle's
    ("Omarchy Dev"): existing installs are still found by the bundled name,
    and the new install's name, which the layout digest binds, comes from
    the payload's metadata in every phase."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def _metadata(self, name):
        data = FakeInstaller([]).data
        data["os_list"][0]["default_os_name"] = name
        return data

    def _installer(self, members, data):
        installer = FakeInstaller(members)
        installer.data = data
        return installer

    def _digest(self, installer, label):
        inventory = collect_inventory(
            installer, [], [], STUB_SIZE, ALIGN, existing_install_label=label
        )
        # The whole record the runtime journals, new_install_name included:
        # it is part of the layout digest both phases must agree on.
        return normalized_inventory(
            inventory["system_store_identifier"],
            inventory["candidates"],
            inventory.get("new_install_name"),
        )

    def _phase(self, mode, members, *, payload_metadata=True):
        from omarchy_runtime import EngineRuntime

        values = {"OMARCHY_ENGINE_JOURNAL": str(self.root / f"{mode}.jsonl")}
        if payload_metadata:
            values["OMARCHY_ENGINE_METADATA"] = str(self.root / "metadata.json")
        runtime = EngineRuntime(mode=mode, values=values)
        with patch(
            "omarchy_runtime.omarchy_asahi.load_metadata",
            return_value=self._metadata("Omarchy Dev"),
        ):
            data = runtime.metadata(self._metadata("Omarchy"))
        return self._digest(
            self._installer(members, data), runtime.existing_install_label
        )

    def test_plan_and_install_approve_the_same_name_for_a_renamed_payload(self):
        members = existing_install_parts()
        inspected = self._phase("inspect", members)
        planned = self._phase("plan", members)
        installing = self._phase("install", members)
        self.assertIn("replace", [c["kind"] for c in installing["candidates"]])
        self.assertEqual(installing["new_install_name"], "Omarchy Dev")
        self.assertEqual(planned["new_install_name"], "Omarchy Dev")
        self.assertEqual(planned["layout_digest"], inspected["layout_digest"])
        self.assertEqual(installing["layout_digest"], planned["layout_digest"])

    def test_planning_from_the_bundled_metadata_binds_another_name(self):
        # An app that supplies no metadata to planning: the bundled name is
        # planned and the install computes the payload's, so the unchanged
        # disk would be refused as changed. Apps that predate the field are
        # turned away by the engine's minimum_app_version.
        members = existing_install_parts()
        planned = self._phase("plan", members, payload_metadata=False)
        installing = self._phase("install", members)
        self.assertEqual(planned["new_install_name"], "Omarchy 2")
        self.assertNotEqual(installing["layout_digest"], planned["layout_digest"])

    def test_the_payload_name_alone_used_to_drop_the_existing_install(self):
        members = existing_install_parts()
        planned = self._digest(
            self._installer(members, self._metadata("Omarchy")), None
        )
        renamed = self._digest(
            self._installer(members, self._metadata("Omarchy Dev")), None
        )
        self.assertNotIn("replace", [c["kind"] for c in renamed["candidates"]])
        self.assertNotEqual(renamed["layout_digest"], planned["layout_digest"])

    def test_a_real_layout_change_still_changes_the_digest(self):
        planned = self._phase("plan", existing_install_parts())
        changed = existing_install_parts()
        changed[-1].size -= 16 * MIB
        installing = self._phase("install", changed)
        self.assertNotEqual(installing["layout_digest"], planned["layout_digest"])

    def test_bundled_label_comes_from_the_single_omarchy_target(self):
        from omarchy_planner import existing_install_label

        data = {"os_list": [{"omarchy_target": "apple-silicon-full-os",
                             "default_os_name": "Omarchy"}]}
        self.assertEqual(existing_install_label(data), "Omarchy")
        self.assertIsNone(existing_install_label({"os_list": []}))
        self.assertIsNone(existing_install_label(None))
        twice = {"os_list": data["os_list"] * 2}
        self.assertIsNone(existing_install_label(twice))


if __name__ == "__main__":
    unittest.main()
