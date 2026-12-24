#if os(macOS)
  import CryptoKit
  import Darwin
  import Foundation
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  final class NativeStage1ExecutionJournalTests: XCTestCase {
    private let bindingDigest = "sha256:" + String(repeating: "b", count: 64)
    private let planDigest = String(repeating: "a", count: 64)
    private let engineDigest = "sha256:" + String(repeating: "1", count: 64)
    private let metadataDigest = "sha256:" + String(repeating: "2", count: 64)
    private let payloadDigest = "sha256:" + String(repeating: "3", count: 64)

    private let stubUUID = "11111111-1111-4111-8111-111111111111"
    private let efiUUID = "22222222-2222-4222-8222-222222222222"
    private let bootUUID = "33333333-3333-4333-8333-333333333333"
    private let rootUUID = "44444444-4444-4444-8444-444444444444"
    private let vgid = "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"

    private func makePrivateWorkDir() throws -> URL {
      let dir = FileManager.default.temporaryDirectory
        .appendingPathComponent("stage1-journal-test-\(UUID().uuidString)", isDirectory: true)
      guard Darwin.mkdir(dir.path, 0o700) == 0 else {
        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
      }
      return dir
    }

    private func makeSampleMessages() -> (
      EngineInspectionMessage, EngineInventoryMessage, EnginePlanMessage
    ) {
      let inspection = EngineInspectionMessage(
        deviceIdentifier: "apple,j314s",
        support: "supported"
      )
      let candidate = EngineInstallCandidate(
        kind: "free",
        sourceIdentifier: "disk0s2",
        offsetBytes: 100_000_000_000,
        lengthBytes: 80_000_000_000,
        minimumInstallBytes: 30_000_000_000,
        minimumContainerBytes: 0,
        identityDigest: nil,
        recommendedInstallBytes: 60_000_000_000,
        recommendedContainerBytes: 0
      )
      let provisional = EngineInventoryMessage(
        layoutDigest: "",
        systemStoreIdentifier: "disk0",
        candidates: [candidate]
      )
      let inventory = EngineInventoryMessage(
        layoutDigest: provisional.computedLayoutDigest,
        systemStoreIdentifier: "disk0",
        candidates: [candidate]
      )
      let provisionalPlan = EnginePlanMessage(
        planDigest: "",
        deviceIdentifier: "apple,j314s",
        storeIdentifier: "disk0",
        layoutDigest: inventory.layoutDigest,
        candidateKind: "free",
        sourceIdentifier: "disk0s2",
        offsetBytes: 100_000_000_000,
        lengthBytes: 60_000_000_000,
        engineVersion: "0.9.2",
        engineDigest: engineDigest,
        metadataDigest: metadataDigest,
        payloadDigest: payloadDigest,
        repairManifestDigest: nil,
        requiredHumanSteps: ["restart-into-recovery"]
      )
      let plan = EnginePlanMessage(
        planDigest: provisionalPlan.computedPlanDigest,
        deviceIdentifier: provisionalPlan.deviceIdentifier,
        storeIdentifier: provisionalPlan.storeIdentifier,
        layoutDigest: provisionalPlan.layoutDigest,
        candidateKind: provisionalPlan.candidateKind,
        sourceIdentifier: provisionalPlan.sourceIdentifier,
        offsetBytes: provisionalPlan.offsetBytes,
        lengthBytes: provisionalPlan.lengthBytes,
        engineVersion: provisionalPlan.engineVersion,
        engineDigest: provisionalPlan.engineDigest,
        metadataDigest: provisionalPlan.metadataDigest,
        payloadDigest: provisionalPlan.payloadDigest,
        repairManifestDigest: provisionalPlan.repairManifestDigest,
        requiredHumanSteps: provisionalPlan.requiredHumanSteps
      )
      return (inspection, inventory, plan)
    }

    private func makeSampleAPFSEvidence(planDigest: String) throws -> Data {
      try APFSTargetPreparedEvidence(
        offsetBytes: 100_000_000_000,
        partitionIdentifier: "disk0s4",
        planDigest: planDigest,
        sizeBytes: 4_000_000_000,
        uuid: stubUUID
      ).canonicalJSONData()
    }

    private func makeSampleInstalledEvidence(planDigest: String) throws -> Data {
      try StubAndESPInstalledEvidence(
        apfsVGID: vgid,
        efiPartition: efiUUID.lowercased(),
        planDigest: planDigest,
        populatedPartitions: [
          PopulatedPartitionEvidence(
            name: "EFI",
            partitionIdentifier: "disk0s5",
            partitionUUID: efiUUID.lowercased(),
            partitionSizeBytes: 524_288_000,
            population: "esp",
            installedBytes: 12_345,
            verification: PopulatedPartitionEvidence.copiedTreeVerification,
            contentSHA256: String(repeating: "d", count: 64)
          ),
          PopulatedPartitionEvidence(
            name: "Boot",
            partitionIdentifier: "disk0s6",
            partitionUUID: bootUUID.lowercased(),
            partitionSizeBytes: 1_000_000_000,
            population: "boot.img",
            installedBytes: 40_960,
            verification: "raw-prefix-sha256",
            contentSHA256: String(repeating: "e", count: 64)
          ),
          PopulatedPartitionEvidence(
            name: "Root",
            partitionIdentifier: "disk0s7",
            partitionUUID: rootUUID.lowercased(),
            partitionSizeBytes: 54_000_000_000,
            population: "root.img",
            installedBytes: 81_920,
            verification: "source-sha256-write-flushed-v1",
            contentSHA256: String(repeating: "f", count: 64)
          ),
        ],
        startupVolumeIcon: StartupVolumeIconEvidence(
          member: "omarchy-volume.icns",
          installedBytes: 2_048,
          contentSHA256: String(repeating: "9", count: 64)
        ),
        systemVolume: "disk3s1"
      ).canonicalJSONData()
    }

    private func makeSampleHandoffEvidence(planDigest: String) throws -> Data {
      try RecoveryHandoffPreparedEvidence(planDigest: planDigest).canonicalJSONData()
    }

    // MARK: - 1. All 11 Prefix States (0 through 10), Including 0-Byte Empty Journal

    func testAllElevenPrefixStates0Through10IncludingEmptyZeroByteJournal() throws {
      let workDir = try makePrivateWorkDir()
      defer { try? FileManager.default.removeItem(at: workDir) }

      let (inspection, inventory, plan) = makeSampleMessages()

      // Record 0: brand-new empty 0-byte journal.
      let journal = try NativeStage1ExecutionJournal(
        workingDirectory: workDir, bindingDigest: bindingDigest)
      XCTAssertEqual(try journal.classifyResumeState(), .empty)
      XCTAssertTrue(journal.provesNoMutationOnDisk())
      XCTAssertEqual(try journal.readTranscriptData().count, 0)

      // Reopen existing 0-byte journal explicitly (must not fail on TrustCore).
      let reopenedEmpty = try NativeStage1ExecutionJournal(
        workingDirectory: workDir, bindingDigest: bindingDigest)
      XCTAssertEqual(try reopenedEmpty.classifyResumeState(), .empty)
      XCTAssertTrue(reopenedEmpty.provesNoMutationOnDisk())

      // Record 1: inspection
      try journal.appendInspection(inspection)
      XCTAssertEqual(
        try NativeStage1ExecutionJournal(workingDirectory: workDir, bindingDigest: bindingDigest)
          .classifyResumeState(),
        .inspected
      )
      XCTAssertTrue(journal.provesNoMutationOnDisk())

      // Record 2: inventory
      _ = try journal.recordOrMergeInventory(inventory)
      XCTAssertEqual(
        try NativeStage1ExecutionJournal(workingDirectory: workDir, bindingDigest: bindingDigest)
          .classifyResumeState(),
        .inventoried
      )
      XCTAssertTrue(journal.provesNoMutationOnDisk())

      // Record 3: plan
      try journal.appendPlan(plan)
      XCTAssertEqual(
        try NativeStage1ExecutionJournal(workingDirectory: workDir, bindingDigest: bindingDigest)
          .classifyResumeState(),
        .planned
      )
      XCTAssertTrue(journal.provesNoMutationOnDisk())

      // Record 4: apfs_preparation_started
      try journal.appendEvent(planDigest: plan.planDigest, name: "apfs_preparation_started")
      XCTAssertEqual(
        try NativeStage1ExecutionJournal(workingDirectory: workDir, bindingDigest: bindingDigest)
          .classifyResumeState(),
        .ambiguousAPFSPreparation
      )
      XCTAssertFalse(journal.provesNoMutationOnDisk())

      // Record 5: apfs-target-prepared
      try journal.appendCheckpoint(
        planDigest: plan.planDigest,
        identifier: "apfs-target-prepared",
        phase: "apfs_preparation",
        evidenceData: try makeSampleAPFSEvidence(planDigest: plan.planDigest)
      )
      XCTAssertEqual(
        try NativeStage1ExecutionJournal(workingDirectory: workDir, bindingDigest: bindingDigest)
          .classifyResumeState(),
        .apfsTargetPrepared
      )

      // Record 6: stub_and_esp_started
      try journal.appendEvent(planDigest: plan.planDigest, name: "stub_and_esp_started")
      XCTAssertEqual(
        try NativeStage1ExecutionJournal(workingDirectory: workDir, bindingDigest: bindingDigest)
          .classifyResumeState(),
        .ambiguousStubAndESP
      )

      // Record 7: stub-and-esp-installed
      try journal.appendCheckpoint(
        planDigest: plan.planDigest,
        identifier: "stub-and-esp-installed",
        phase: "stub_and_esp",
        evidenceData: try makeSampleInstalledEvidence(planDigest: plan.planDigest)
      )
      XCTAssertEqual(
        try NativeStage1ExecutionJournal(workingDirectory: workDir, bindingDigest: bindingDigest)
          .classifyResumeState(),
        .stubAndESPInstalled
      )
      XCTAssertFalse(
        journal.isRecoveryAuthorizationRetryEligible(
          planDigest: plan.planDigest, deviceIdentifier: "apple,j314s", storeIdentifier: "disk0")
      )

      // Record 8: recovery_handoff_started (broad retry eligible!)
      try journal.appendEvent(planDigest: plan.planDigest, name: "recovery_handoff_started")
      XCTAssertEqual(
        try NativeStage1ExecutionJournal(workingDirectory: workDir, bindingDigest: bindingDigest)
          .classifyResumeState(),
        .recoveryHandoffStarted
      )
      XCTAssertTrue(
        journal.isRecoveryAuthorizationRetryEligible(
          planDigest: plan.planDigest, deviceIdentifier: "apple,j314s", storeIdentifier: "disk0")
      )

      // Record 9: recovery-handoff-prepared
      try journal.appendCheckpoint(
        planDigest: plan.planDigest,
        identifier: "recovery-handoff-prepared",
        phase: "awaiting_recovery",
        evidenceData: try makeSampleHandoffEvidence(planDigest: plan.planDigest)
      )
      XCTAssertEqual(
        try NativeStage1ExecutionJournal(workingDirectory: workDir, bindingDigest: bindingDigest)
          .classifyResumeState(),
        .recoveryHandoffPrepared
      )

      // Record 10: completion awaiting_recovery
      try journal.appendCompletion(planDigest: plan.planDigest, outcome: "awaiting_recovery")
      let finalReopened = try NativeStage1ExecutionJournal(
        workingDirectory: workDir, bindingDigest: bindingDigest)
      XCTAssertEqual(try finalReopened.classifyResumeState(), .completedAwaitingRecovery)
      XCTAssertEqual(finalReopened.records.count, 10)
      XCTAssertEqual(finalReopened.completionOutcome, "awaiting_recovery")

      // TrustCore must accept the full 10-line native transcript without modification.
      let validated = try AppleInstallerTrustCore().validateEngineTranscript(
        try finalReopened.readTranscriptData())
      XCTAssertEqual(validated.completion, .awaitingRecovery)
      XCTAssertEqual(validated.checkpoints.count, 3)
    }

    // MARK: - 2. Record 2 Inventory Merge Semantics (omarchy_contract.py:91-139)

    func testRecord2InventoryMergeMatchesPythonOmarchyContractSemantics() throws {
      let workDir = try makePrivateWorkDir()
      defer { try? FileManager.default.removeItem(at: workDir) }

      let (inspection, _, _) = makeSampleMessages()
      let recordedCandidate = EngineInstallCandidate(
        kind: "resize",
        sourceIdentifier: "disk0s2",
        offsetBytes: 100_000_000_000,
        lengthBytes: 80_000_000_000,
        minimumInstallBytes: 35_000_000_000,
        minimumContainerBytes: 120_000_000_000,
        identityDigest: nil,
        recommendedInstallBytes: 50_000_000_000,
        recommendedContainerBytes: 130_000_000_000
      )
      let recordedInvProv = EngineInventoryMessage(
        layoutDigest: "", systemStoreIdentifier: "disk0", candidates: [recordedCandidate])
      let recordedInv = EngineInventoryMessage(
        layoutDigest: recordedInvProv.computedLayoutDigest,
        systemStoreIdentifier: "disk0",
        candidates: [recordedCandidate]
      )

      let journal = try NativeStage1ExecutionJournal(
        workingDirectory: workDir, bindingDigest: bindingDigest)
      try journal.appendInspection(inspection)
      _ = try journal.recordOrMergeInventory(recordedInv)

      // Live candidate has same layout_digest (geometry unchanged) but lower
      // minimum_install_bytes, higher minimum_container_bytes, and lower recommended_install_bytes.
      let liveCandidate = EngineInstallCandidate(
        kind: "resize",
        sourceIdentifier: "disk0s2",
        offsetBytes: 100_000_000_000,
        lengthBytes: 80_000_000_000,
        minimumInstallBytes: 30_000_000_000,  // smaller -> max takes recorded 35 GB
        minimumContainerBytes: 125_000_000_000,  // larger -> max takes live 125 GB
        identityDigest: nil,
        recommendedInstallBytes: 32_000_000_000,  // clamped up to merged minimum 35 GB!
        recommendedContainerBytes: 122_000_000_000  // clamped up to merged minimum 125 GB!
      )
      let liveInv = EngineInventoryMessage(
        layoutDigest: recordedInv.layoutDigest,
        systemStoreIdentifier: "disk0",
        candidates: [liveCandidate]
      )

      let reopened = try NativeStage1ExecutionJournal(
        workingDirectory: workDir, bindingDigest: bindingDigest)
      let merged = try reopened.recordOrMergeInventory(liveInv)
      XCTAssertEqual(merged.candidates.count, 1)
      XCTAssertEqual(merged.candidates[0].minimumInstallBytes, 35_000_000_000)
      XCTAssertEqual(merged.candidates[0].minimumContainerBytes, 125_000_000_000)
      XCTAssertEqual(merged.candidates[0].recommendedInstallBytes, 35_000_000_000)
      XCTAssertEqual(merged.candidates[0].recommendedContainerBytes, 125_000_000_000)

      // Changing geometry (layout_digest mismatch) MUST be rejected.
      let shiftedInv = EngineInventoryMessage(
        layoutDigest: "sha256:" + String(repeating: "0", count: 64),
        systemStoreIdentifier: "disk0",
        candidates: [liveCandidate]
      )
      XCTAssertThrowsError(try reopened.recordOrMergeInventory(shiftedInv))
    }

    // MARK: - 3. 3-Way 4→3 Rollback + Performance Sidecar + UncommittedAPFSJournalReconciler

    func testFourToThreeRollbackAndPerformanceSidecarWithReconciler() throws {
      let workDir = try makePrivateWorkDir()
      defer { try? FileManager.default.removeItem(at: workDir) }

      let (inspection, inventory, plan) = makeSampleMessages()
      let journal = try NativeStage1ExecutionJournal(
        workingDirectory: workDir, bindingDigest: bindingDigest)
      try journal.appendInspection(inspection)
      _ = try journal.recordOrMergeInventory(inventory)
      try journal.appendPlan(plan)
      let prefixBeforeEvent = try journal.readTranscriptData()

      // Record performance sidecar lines and check mode + exact filename.
      journal.recordPerformance(phase: "preflight", seconds: 0.42, outcome: "completed")
      XCTAssertEqual(
        journal.performanceLogURL.lastPathComponent,
        "\(journal.journalURL.lastPathComponent).performance.jsonl")
      var perfStat = stat()
      XCTAssertEqual(lstat(journal.performanceLogURL.path, &perfStat), 0)
      XCTAssertEqual(perfStat.st_mode & 0o777, 0o600)

      // Append record 4 (`apfs_preparation_started`).
      try journal.appendEvent(planDigest: plan.planDigest, name: "apfs_preparation_started")
      XCTAssertFalse(journal.provesNoMutationOnDisk())

      // Verify UncommittedAPFSJournalReconciler recognizes the 4-line journal AND its .performance.jsonl companion!
      let discovered = UncommittedAPFSJournalReconciler.discoverLegacyJournals(
        in: workDir,
        expectedDeviceIdentifier: "apple,j314s",
        expectedStoreIdentifier: "disk0",
        currentBindingDigest: bindingDigest
      )
      if case .scanned(let entries) = discovered {
        XCTAssertEqual(entries.count, 1)
        XCTAssertTrue(entries[0].hasPerformanceCompanion)
        XCTAssertTrue(entries[0].isCurrentBinding)
      } else {
        XCTFail("expected reconciler to scan native journal cleanly, got \(discovered)")
      }

      // Wrong event name returns .notRolledBack without touching disk.
      XCTAssertEqual(journal.rollbackUncommittedEvent("stub_and_esp_started"), .notRolledBack)
      XCTAssertEqual(journal.records.count, 4)

      // Forced rename failure returns .notRolledBack, unlinks temp file cleanly,
      // AND leaves UncommittedAPFSJournalReconciler able to scan cleanly!
      XCTAssertEqual(
        journal.rollbackUncommittedEvent(
          "apfs_preparation_started",
          renameFile: { _, _ in
            errno = EIO
            return -1
          }
        ),
        .notRolledBack
      )
      XCTAssertEqual(journal.records.count, 4)
      let journalsDir = journal.journalURL.deletingLastPathComponent()
      let remainingFiles = try FileManager.default.contentsOfDirectory(
        atPath: journalsDir.path)
      XCTAssertFalse(
        remainingFiles.contains { $0.contains(".rollback.") },
        "failed rename must never leave stray .rollback.* temp file behind"
      )
      if case .scanned(let afterRenameFail) =
        UncommittedAPFSJournalReconciler.discoverLegacyJournals(
          in: workDir,
          expectedDeviceIdentifier: "apple,j314s",
          expectedStoreIdentifier: "disk0",
          currentBindingDigest: bindingDigest
        )
      {
        XCTAssertEqual(afterRenameFail.count, 1)
      } else {
        XCTFail("reconciler must still scan cleanly after failed rollback rename")
      }

      // Forced post-rename directory fsync failure returns .rolledBackUnflushedDirectory!
      XCTAssertEqual(
        journal.rollbackUncommittedEvent(
          "apfs_preparation_started",
          fsyncDirectory: { _ in
            errno = EIO
            return -1
          }
        ),
        .rolledBackUnflushedDirectory
      )
      XCTAssertEqual(journal.records.count, 3)
      XCTAssertEqual(try journal.readTranscriptData(), prefixBeforeEvent)

      // Re-append record 4 and verify clean .rolledBack path with 0600 mode!
      try journal.appendEvent(planDigest: plan.planDigest, name: "apfs_preparation_started")
      XCTAssertEqual(journal.rollbackUncommittedEvent("apfs_preparation_started"), .rolledBack)
      XCTAssertEqual(journal.records.count, 3)
      XCTAssertTrue(journal.provesNoMutationOnDisk())
      XCTAssertEqual(try journal.readTranscriptData(), prefixBeforeEvent)
      var journalStat = stat()
      XCTAssertEqual(lstat(journal.journalURL.path, &journalStat), 0)
      XCTAssertEqual(journalStat.st_mode & 0o777, 0o600)
    }

    func testFullPrefixValidationRejectsEarlierRecordCorruptionInMultiRecordJournal() throws {
      let workDir = try makePrivateWorkDir()
      defer { try? FileManager.default.removeItem(at: workDir) }

      let (inspection, inventory, plan) = makeSampleMessages()
      let journal = try NativeStage1ExecutionJournal(
        workingDirectory: workDir, bindingDigest: bindingDigest)
      try journal.appendInspection(inspection)
      _ = try journal.recordOrMergeInventory(inventory)
      try journal.appendPlan(plan)
      // Write a bogus earlier event name at record 4, then valid checkpoint 5 + event 6 + checkpoint 7.
      try journal.appendEvent(planDigest: plan.planDigest, name: "unexpected_stage_event")
      try journal.appendCheckpoint(
        planDigest: plan.planDigest,
        identifier: "apfs-target-prepared",
        phase: "apfs_preparation",
        evidenceData: try makeSampleAPFSEvidence(planDigest: plan.planDigest)
      )
      try journal.appendEvent(planDigest: plan.planDigest, name: "stub_and_esp_started")
      try journal.appendCheckpoint(
        planDigest: plan.planDigest,
        identifier: "stub-and-esp-installed",
        phase: "stub_and_esp",
        evidenceData: try makeSampleInstalledEvidence(planDigest: plan.planDigest)
      )

      // Reopen: classifyResumeState MUST validate ALL earlier records (0..6) and reject record 4!
      let reopened = try NativeStage1ExecutionJournal(
        workingDirectory: workDir, bindingDigest: bindingDigest)
      XCTAssertThrowsError(try reopened.classifyResumeState()) { error in
        if case NativeStage1JournalError.corruptJournal(let msg) = error {
          XCTAssertTrue(msg.contains("record 4"))
        } else {
          XCTFail("expected corruptJournal for bad record 4, got \(error)")
        }
      }
    }

    // MARK: - 4. Independent Python Cross-Language Golden Fixtures (Byte-for-Byte Identical!)

    func testPythonCrossLanguageGoldenFixturesByteForByteIdentical() throws {
      let tempDir = try makePrivateWorkDir()
      defer { try? FileManager.default.removeItem(at: tempDir) }

      // Build a real synthetic ZIP + ESP directory to cross-check ESP tree hash too.
      let bootBin = Data("STAGE2_BOOT_BIN".utf8)
      let efiBin = Data("EFI_BOOTAA64".utf8)
      let zipBytes = try PayloadZIPArchiveTests.buildZIP([
        PayloadZIPArchiveTests.SyntheticZIPEntry(path: "esp/EFI/BOOT/BOOTAA64.EFI", data: efiBin),
        PayloadZIPArchiveTests.SyntheticZIPEntry(path: "esp/m1n1/boot.bin", data: bootBin),
      ])
      let (archive, _) = try PayloadZIPArchiveTests.openArchive(from: zipBytes, in: tempDir)
      let espDir = tempDir.appendingPathComponent("esp-mount", isDirectory: true)
      try archive.extractESPTree(to: espDir, fileMode: 0o644, directoryMode: 0o755)
      let swiftTree = try ESPTreeVerifier.verifyESPTree(
        espMountURL: espDir,
        payloadZIP: archive,
        layout: [
          "esp/EFI/BOOT/BOOTAA64.EFI": "EFI/BOOT/BOOTAA64.EFI",
          "esp/m1n1/boot.bin": "m1n1/boot.bin",
        ]
      )

      let pyScript = """
        import hashlib, json, struct, sys

        plan = sys.argv[1]
        stub_uuid = sys.argv[2]
        efi_uuid = sys.argv[3].lower()
        boot_uuid = sys.argv[4].lower()
        root_uuid = sys.argv[5].lower()
        vgid = sys.argv[6].upper()

        apfs = json.dumps({
          "plan_digest": plan,
          "partition_identifier": "disk0s4",
          "uuid": stub_uuid,
          "offset_bytes": 100000000000,
          "size_bytes": 4000000000,
        }, sort_keys=True, separators=(",", ":"))

        installed = json.dumps({
          "plan_digest": plan,
          "apfs_vgid": vgid,
          "system_volume": "disk3s1",
          "efi_partition": efi_uuid,
          "populated_partitions": [
            {
              "name": "EFI",
              "partition_identifier": "disk0s5",
              "partition_uuid": efi_uuid,
              "partition_size_bytes": 524288000,
              "population": "esp",
              "installed_bytes": 12345,
              "verification": "copied-tree-sha256",
              "content_sha256": "d" * 64,
            },
            {
              "name": "Boot",
              "partition_identifier": "disk0s6",
              "partition_uuid": boot_uuid,
              "partition_size_bytes": 1000000000,
              "population": "boot.img",
              "installed_bytes": 40960,
              "verification": "raw-prefix-sha256",
              "content_sha256": "e" * 64,
            },
            {
              "name": "Root",
              "partition_identifier": "disk0s7",
              "partition_uuid": root_uuid,
              "partition_size_bytes": 54000000000,
              "population": "root.img",
              "installed_bytes": 81920,
              "verification": "source-sha256-write-flushed-v1",
              "content_sha256": "f" * 64,
            },
          ],
          "startup_volume_icon": {
            "member": "omarchy-volume.icns",
            "installed_bytes": 2048,
            "content_sha256": "9" * 64,
            "verification": "stub-file-sha256",
          },
        }, sort_keys=True, separators=(",", ":"))

        handoff = json.dumps({
          "plan_digest": plan,
          "outcome": "awaiting_recovery",
        }, sort_keys=True, separators=(",", ":"))

        receipt = json.dumps({
          "plan_digest": plan,
          "partitions": [
            {"uuid": stub_uuid.upper(), "offset_bytes": 100000000000, "size_bytes": 4000000000},
            {"uuid": efi_uuid.upper(), "offset_bytes": 104000000000, "size_bytes": 524288000},
            {"uuid": boot_uuid.upper(), "offset_bytes": 104524288000, "size_bytes": 1000000000},
            {"uuid": root_uuid.upper(), "offset_bytes": 105524288000, "size_bytes": 54000000000},
          ],
        }, sort_keys=True, separators=(",", ":"))

        # Exact omarchy_asahi.py:2830-2860 ESP tree digest
        h = hashlib.sha256()
        for name, body in sorted([
          ("esp/EFI/BOOT/BOOTAA64.EFI", b"EFI_BOOTAA64"),
          ("esp/m1n1/boot.bin", b"STAGE2_BOOT_BIN"),
        ]):
          enc = name.encode("utf-8")
          h.update(struct.pack(">Q", len(enc)))
          h.update(enc)
          h.update(hashlib.sha256(body).digest())

        print(json.dumps({
          "apfs": apfs,
          "installed": installed,
          "handoff": handoff,
          "receipt": receipt,
          "esp_sha256": h.hexdigest(),
        }))
        """

      let outData = try BoundedProcessRunner.run(
        executable: "/usr/bin/python3",
        arguments: ["-c", pyScript, planDigest, stubUUID, efiUUID, bootUUID, rootUUID, vgid],
        timeout: 15,
        outputLimit: 1_048_576
      )
      let golden = try XCTUnwrap(
        JSONSerialization.jsonObject(with: outData) as? [String: String]
      )

      let swiftReceipt = try PreWritePartitionReceipt(
        planDigest: planDigest,
        partitions: [
          PreWritePartitionRecord(
            role: .stub, partitionIdentifier: "disk0s4", uuid: stubUUID,
            offsetBytes: 100_000_000_000, sizeBytes: 4_000_000_000),
          PreWritePartitionRecord(
            role: .efi, partitionIdentifier: "disk0s5", uuid: efiUUID,
            offsetBytes: 104_000_000_000, sizeBytes: 524_288_000),
          PreWritePartitionRecord(
            role: .boot, partitionIdentifier: "disk0s6", uuid: bootUUID,
            offsetBytes: 104_524_288_000, sizeBytes: 1_000_000_000),
          PreWritePartitionRecord(
            role: .root, partitionIdentifier: "disk0s7", uuid: rootUUID,
            offsetBytes: 105_524_288_000, sizeBytes: 54_000_000_000),
        ]
      ).encodedRemovalReceiptData()

      XCTAssertEqual(
        String(decoding: try makeSampleAPFSEvidence(planDigest: planDigest), as: UTF8.self),
        golden["apfs"],
        "apfs-target-prepared.evidence must be byte-for-byte identical to Python"
      )
      XCTAssertEqual(
        String(decoding: swiftReceipt, as: UTF8.self),
        golden["receipt"],
        "partitions.receipt must be byte-for-byte identical to Python"
      )
      XCTAssertEqual(
        String(decoding: try makeSampleInstalledEvidence(planDigest: planDigest), as: UTF8.self),
        golden["installed"],
        "stub-and-esp-installed.evidence must be byte-for-byte identical to Python"
      )
      XCTAssertEqual(
        String(decoding: try makeSampleHandoffEvidence(planDigest: planDigest), as: UTF8.self),
        golden["handoff"],
        "recovery-handoff-prepared.evidence must be byte-for-byte identical to Python"
      )
      XCTAssertEqual(swiftTree.installedBytes, UInt64(efiBin.count + bootBin.count))
      XCTAssertEqual(swiftTree.sha256Hex, golden["esp_sha256"])
    }

    // MARK: - 5. Historical Python ESP Compatibility Fallback (Retained Foreign stage1-j700.bin)

    func testHistoricalPythonESPLayoutCompatibilityWithRetainedForeignStage1J700() throws {
      let tempDir = try makePrivateWorkDir()
      defer { try? FileManager.default.removeItem(at: tempDir) }

      let zipBytes = try PayloadZIPArchiveTests.buildZIP([
        PayloadZIPArchiveTests.SyntheticZIPEntry(
          path: "esp/EFI/BOOT/BOOTAA64.EFI", data: Data("efi".utf8)),
        PayloadZIPArchiveTests.SyntheticZIPEntry(
          path: "esp/m1n1/boot.bin", data: Data("boot-stage2".utf8)),
        PayloadZIPArchiveTests.SyntheticZIPEntry(
          path: "esp/aurora/stage1-j700.bin", data: Data("foreign-j700-stage1".utf8)),
      ])
      let (archive, _) = try PayloadZIPArchiveTests.openArchive(from: zipBytes, in: tempDir)

      // On M1 Pro (j314sap) under legacyM1N1 strategy:
      // - Swift ESPBoardLayout.plan prunes foreign esp/aurora/stage1-j700.bin (#288).
      // - Historical Python esp_board_layout kept esp/aurora/stage1-j700.bin on disk.
      let strategy: Stage1BootStrategy = .legacyM1N1
      let swiftLayout = try ESPBoardLayout.plan(
        deviceClass: "j314sap",
        osFirmware: "13.5",
        members: archive.nonDirectoryESPMembers,
        strategy: strategy
      )
      XCTAssertNil(swiftLayout["esp/aurora/stage1-j700.bin"])

      let pythonLayout = try ESPTreeVerifier.computeHistoricalPythonESPLayout(
        deviceClass: "j314sap",
        members: archive.nonDirectoryESPMembers,
        strategy: strategy
      )
      XCTAssertEqual(pythonLayout["esp/aurora/stage1-j700.bin"], "aurora/stage1-j700.bin")

      // Simulate an ESP created by Python BEFORE cutover (retaining aurora/stage1-j700.bin).
      let pythonESP = tempDir.appendingPathComponent("python-esp", isDirectory: true)
      try archive.extractESPTree(to: pythonESP, fileMode: 0o644, directoryMode: 0o755)
      let pythonCheckpoint = try ESPTreeVerifier.verifyESPTree(
        espMountURL: pythonESP,
        payloadZIP: archive,
        layout: pythonLayout
      )

      // Swift layout alone fails BEFORE hashing with dropped-member presence error!
      XCTAssertThrowsError(
        try ESPTreeVerifier.verifyESPTree(
          espMountURL: pythonESP,
          payloadZIP: archive,
          layout: swiftLayout
        )
      )

      // Record 7-8 checkpoint verification MUST catch that dropped-member failure and
      // accept the valid Python checkpoint via historical Python layout fallback!
      try ESPTreeVerifier.verifyRecordedESPCheckpoint(
        espMountURL: pythonESP,
        payloadZIP: archive,
        deviceClass: "j314sap",
        osFirmware: "13.5",
        strategy: strategy,
        expectedBytes: pythonCheckpoint.installedBytes,
        expectedSHA256: pythonCheckpoint.sha256Hex
      )

      // Tampering with a file on that ESP MUST STILL fail closed!
      try Data("tampered".utf8).write(
        to: pythonESP.appendingPathComponent("aurora/stage1-j700.bin"))
      XCTAssertThrowsError(
        try ESPTreeVerifier.verifyRecordedESPCheckpoint(
          espMountURL: pythonESP,
          payloadZIP: archive,
          deviceClass: "j314sap",
          osFirmware: "13.5",
          strategy: strategy,
          expectedBytes: pythonCheckpoint.installedBytes,
          expectedSHA256: pythonCheckpoint.sha256Hex
        )
      )
    }

    // MARK: - 6. InstallerRemovalLogWriter <-> OmarchyRemovalRecognition Interop

    func testInstallerRemovalLogWriterProducesOmarchyRemovalRecognitionCompatibleRecords() throws {
      let espRoot = try makePrivateWorkDir()
      defer { try? FileManager.default.removeItem(at: espRoot) }

      let logURL = try InstallerRemovalLogWriter.write(
        partitions: [
          .init(
            name: "disk0s4", offsetBytes: 100_000_000_000, sizeBytes: 4_000_000_000,
            contentType: "Apple_APFS", uuid: stubUUID),
          .init(
            name: "disk0s5", offsetBytes: 104_000_000_000, sizeBytes: 524_288_000,
            contentType: "EFI", uuid: efiUUID),
          .init(
            name: "disk0s6", offsetBytes: 104_524_288_000, sizeBytes: 1_000_000_000,
            contentType: "Linux Filesystem", uuid: bootUUID),
          .init(
            name: "disk0s7", offsetBytes: 105_524_288_000, sizeBytes: 54_000_000_000,
            contentType: "Linux Filesystem", uuid: rootUUID),
        ],
        notes: ["Recovery staged cleanly."],
        underESPRoot: espRoot
      )

      let logData = try Data(contentsOf: logURL)
      let parsed = try XCTUnwrap(RemovalEvidence.createdPartitions(log: logData))
      XCTAssertEqual(parsed.count, 4)
      XCTAssertEqual(
        parsed,
        [
          RemovalCreatedPartition(uuid: stubUUID, type: "Apple_APFS"),
          RemovalCreatedPartition(uuid: efiUUID, type: "EFI"),
          RemovalCreatedPartition(uuid: bootUUID, type: "Linux Filesystem"),
          RemovalCreatedPartition(uuid: rootUUID, type: "Linux Filesystem"),
        ]
      )

      // Forced fsync failure must prevent publication and clean up temp file.
      let espRoot2 = try makePrivateWorkDir()
      defer { try? FileManager.default.removeItem(at: espRoot2) }
      XCTAssertThrowsError(
        try InstallerRemovalLogWriter.write(
          partitions: [
            .init(
              name: "disk0s4", offsetBytes: 100_000_000_000, sizeBytes: 4_000_000_000,
              contentType: "Apple_APFS", uuid: stubUUID)
          ],
          underESPRoot: espRoot2,
          fsyncFile: { _ in
            errno = EIO
            return -1
          }
        )
      )
      XCTAssertFalse(
        FileManager.default.fileExists(
          atPath: espRoot2.appendingPathComponent("asahi/installer.log").path)
      )
      let asahiFiles =
        (try? FileManager.default.contentsOfDirectory(
          atPath: espRoot2.appendingPathComponent("asahi").path)) ?? []
      XCTAssertTrue(asahiFiles.isEmpty, "failed fsync must leave no temp files behind")
    }

    // MARK: - 7. Clean Pre-Mutation Abort Excludes Geometry Conflicts & Post-Start Errors

    private final class StaticDiskRunner: TargetPartitionCommandRunning, @unchecked Sendable {
      let state: LiveTargetDiskState
      init(state: LiveTargetDiskState) { self.state = state }
      func readLiveDiskState(storeIdentifier: String) throws -> LiveTargetDiskState { state }
      func readResizeLimits(partitionIdentifier: String) throws -> APFSResizeLimits {
        APFSResizeLimits(minimumPreferredSizeBytes: 100_000_000_000)
      }
      func resizeAPFSContainer(partitionIdentifier: String, newSizeBytes: UInt64) throws {}
      func addPartition(
        afterIdentifier: String, filesystem: String, label: String, sizeBytes: UInt64
      ) throws {}
      func formatFAT32(partitionIdentifier: String, volumeLabel: String, volumeID: String?) throws {
      }
    }

    func testCleanPreMutationAbortExcludesGeometryConflictsAndPostStartErrors() throws {
      let macOSPart = StoragePartition(
        identifier: "disk0s2",
        uuid: "99999999-9999-4999-8999-999999999999",
        contentType: "Apple_APFS",
        offsetBytes: 1_048_576,
        sizeBytes: 200_000_000_000
      )
      let state = LiveTargetDiskState(
        storeIdentifier: "disk0",
        diskSizeBytes: 300_000_000_000,
        partitions: [macOSPart],
        containers: [
          StorageAPFSContainer(
            containerReference: "disk1",
            containerUUID: "66666666-6666-4666-8666-666666666666",
            physicalStoreIdentifier: "disk0s2",
            physicalStoreUUID: macOSPart.uuid,
            capacityCeilingBytes: 200_000_000_000,
            capacityFreeBytes: 100_000_000_000,
            volumes: [
              StorageAPFSVolume(
                identifier: "disk1s1",
                uuid: "88888888-8888-4888-8888-888888888888",
                name: "Macintosh HD",
                roles: ["System"],
                mountPoint: "/",
                volumeGroupUUID: "77777777-7777-4777-8777-777777777777"
              )
            ],
            osInstallations: [
              StorageAPFSOSInstallation(
                volumeGroupUUID: "77777777-7777-4777-8777-777777777777",
                label: "Macintosh HD",
                isStub: false,
                version: "15.2",
                systemVolumeIdentifier: "disk1s1",
                dataVolumeIdentifier: "disk1s5"
              )
            ]
          )
        ]
      )
      let partitioner = NativeTargetPartitioner(runner: StaticDiskRunner(state: state))
      let plan = TargetPartitionPlan(
        planDigest: planDigest,
        storeIdentifier: "disk0",
        candidateKind: .free(afterIdentifier: "disk0s2"),
        offsetBytes: 200_001_048_576,
        lengthBytes: 60_000_000_000,
        stubSizeBytes: 4_000_000_000,
        osName: "Omarchy",
        osPartitions: [
          OSPartitionSpec(
            role: .efi, name: "EFI", partitionType: "EFI", expectedContentTypes: ["EFI"],
            sizeBytes: 524_288_000, format: .fat32(volumeID: nil)),
          OSPartitionSpec(
            role: .boot, name: "Boot", partitionType: "Linux",
            expectedContentTypes: ["Linux Filesystem"], sizeBytes: 1_000_000_000, format: .none),
          OSPartitionSpec(
            role: .root, name: "Root", partitionType: "Linux",
            expectedContentTypes: ["Linux Filesystem"], sizeBytes: 10_000_000_000, expand: true,
            format: .none),
        ]
      )
      let safePreboot = PrebootMutationContext(
        hasPrimaryOS: true, bootMode: "macOS", authenticatedOwner: "maralc",
        prebootAdminUsers: ["maralc"]
      )
      let snapshot = try partitioner.preflight(plan: plan, prebootContext: safePreboot)

      // Eligible non-geometry errors -> TRUE
      XCTAssertTrue(
        partitioner.isCleanPreMutationAbort(
          for: TargetPartitioningError.resizeWouldCrossLiveMinimum(
            requestedBytes: 1, minimumPreferredBytes: 2, minimumNoGuardBytes: 2),
          plan: plan, preflightSnapshot: snapshot, prebootContext: safePreboot))
      XCTAssertTrue(
        partitioner.isCleanPreMutationAbort(
          for: TargetPartitioningError.resizeWouldCrossPlanMinimum(
            requestedBytes: 1, planMinimumBytes: 2),
          plan: plan, preflightSnapshot: snapshot, prebootContext: safePreboot))
      XCTAssertTrue(
        partitioner.isCleanPreMutationAbort(
          for: TargetPartitioningError.resizeLimitsUnavailable(partitionIdentifier: "disk0s2"),
          plan: plan, preflightSnapshot: snapshot, prebootContext: safePreboot))
      XCTAssertTrue(
        partitioner.isCleanPreMutationAbort(
          for: TargetPartitioningError.preMutationCheckFailed(
            stage: .preflight, detail: "clean", cleanAbort: true),
          plan: plan, preflightSnapshot: snapshot, prebootContext: safePreboot))

      // Geometry conflicts & post-start errors -> STRICTLY FALSE!
      let disallowed: [TargetPartitioningError] = [
        .geometryDriftBeforeMutation,
        .resizeContainerSizeDrift(
          partitionIdentifier: "disk0s2", expectedSizeBytes: 10, reportedSizeBytes: 20),
        .approvedSourceGeometryChanged(
          sourceIdentifier: "disk0s2", expectedOffset: 1, actualOffset: 2),
        .trappedAPFSContainer(
          partitionIdentifier: "disk0s2", ceilingBytes: 10, partitionSizeBytes: 20),
        .freeExtentMissingOrAmbiguous(offsetBytes: 1, requiredLengthBytes: 2),
        .sourcePartitionMissingOrAmbiguous(identifier: "disk0s2"),
        .preMutationCheckFailed(stage: .betweenChecks, detail: "dirty", cleanAbort: false),
        .mutationFailedAfterStart(
          stage: .resizeContainer(partitionIdentifier: "disk0s2", newSizeBytes: 1),
          detail: "diskutil failed",
          createdPartitionsSoFar: []),
      ]
      for err in disallowed {
        XCTAssertFalse(
          partitioner.isCleanPreMutationAbort(
            for: err, plan: plan, preflightSnapshot: snapshot, prebootContext: safePreboot),
          "must NOT roll back on \(err)"
        )
      }

      // If preboot may have been mutated -> STRICTLY FALSE!
      let unsafePreboot = PrebootMutationContext.conservative
      XCTAssertFalse(
        partitioner.isCleanPreMutationAbort(
          for: TargetPartitioningError.resizeWouldCrossLiveMinimum(
            requestedBytes: 1, minimumPreferredBytes: 2, minimumNoGuardBytes: 2),
          plan: plan, preflightSnapshot: snapshot, prebootContext: unsafePreboot))
    }
  }
#endif
