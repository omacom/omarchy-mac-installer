#if os(macOS)
  import CryptoKit
  import Darwin
  import Foundation
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  final class UncommittedAPFSJournalReconcilerTests: XCTestCase {
    private static let bindingHex = String(repeating: "b", count: 64)
    private static let bindingDigest = "sha256:\(bindingHex)"
    private static let deviceIdentifier = "apple,j414s"
    private static let storeIdentifier = "disk0"
    private static let macOSStoreUUID = "C499AF12-CCFF-4D81-8B31-744089648115"
    private static let macOSContainerUUID = "B3A8CB72-05AF-4943-8488-FFC4E52866C2"
    private static let iscUUID = "11111111-1111-1111-1111-111111111111"
    private static let recoveryUUID = "22222222-2222-2222-2222-222222222222"

    // Exact geometry modeled after #199: 251 GB internal disk, 245.1 GB macOS APFS
    // partition with CapacityCeiling == size, 80 GB requested shrink slice at the end.
    private static let diskSize: UInt64 = 251_000_193_024
    private static let iscOffset: UInt64 = 24_576
    private static let iscSize: UInt64 = 524_288_000
    private static let macOSOffset: UInt64 = 524_312_576
    private static let macOSSize: UInt64 = 245_107_195_904
    private static let recoveryOffset: UInt64 = macOSOffset + macOSSize
    private static let recoverySize: UInt64 = 5_368_684_544
    private static let resizeLength: UInt64 = 80_000_000_000
    private static let resizeOffset: UInt64 = macOSOffset + macOSSize - resizeLength

    func testReconcilesResizeJournalWithPerformanceCompanionWhenDiskMatchesGeometry() throws {
      let root = try makeWorkingDirectory()
      defer { try? FileManager.default.removeItem(at: root) }

      let built = makeValidResizeJournal()
      let journalURL = try writeJournal(built.data, in: root)
      let perfURL = URL(
        fileURLWithPath: journalURL.path
          + UncommittedAPFSJournalReconciler.performanceCompanionSuffix)
      try Data("{\"stage\":\"prepare_target\",\"status\":\"failed\"}\n".utf8).write(to: perfURL)
      try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: perfURL.path)

      let disks = ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
      let package = makePackage(in: root, planDigest: built.planDigest)

      let outcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
        package: package,
        workingDirectory: root,
        disks: disks
      )

      XCTAssertEqual(outcome, .reconciled)
      XCTAssertFalse(FileManager.default.fileExists(atPath: journalURL.path))
      XCTAssertFalse(FileManager.default.fileExists(atPath: perfURL.path))
      let retiredDir = root.appendingPathComponent("retired-execution-journals", isDirectory: true)
      let retiredFolders = try FileManager.default.contentsOfDirectory(
        at: retiredDir, includingPropertiesForKeys: nil)
      XCTAssertEqual(retiredFolders.count, 1)
      let archivedJournal = retiredFolders[0].appendingPathComponent("\(Self.bindingHex).jsonl")
      let archivedPerf = retiredFolders[0].appendingPathComponent(
        "\(Self.bindingHex).jsonl.performance.jsonl")
      XCTAssertTrue(FileManager.default.fileExists(atPath: archivedJournal.path))
      XCTAssertTrue(FileManager.default.fileExists(atPath: archivedPerf.path))
    }

    func testReconcilesFreeSpaceJournalAtExactOffsetAndRejectsShiftedOffset() throws {
      let shrunkMacOSSize = Self.macOSSize - Self.resizeLength
      let exactFreeOffset = Self.macOSOffset + shrunkMacOSSize
      let freeSnapshot = RemovalSnapshot(
        disk: Self.storeIdentifier,
        devicePath: "/dev/\(Self.storeIdentifier)",
        diskSize: Self.diskSize,
        macOSStoreUUID: Self.macOSStoreUUID,
        macOSContainerUUID: Self.macOSContainerUUID,
        partitions: [
          RemovalPartition(
            identifier: "disk0s1", uuid: Self.iscUUID, type: "Apple_APFS_ISC",
            offset: Self.iscOffset, size: Self.iscSize, name: ""),
          RemovalPartition(
            identifier: "disk0s2", uuid: Self.macOSStoreUUID, type: "Apple_APFS",
            offset: Self.macOSOffset, size: shrunkMacOSSize, name: ""),
          RemovalPartition(
            identifier: "disk0s3", uuid: Self.recoveryUUID, type: "Apple_APFS_Recovery",
            offset: Self.recoveryOffset, size: Self.recoverySize, name: ""),
        ],
        containers: [
          RemovalContainer(
            uuid: Self.macOSContainerUUID,
            storeUUID: Self.macOSStoreUUID,
            volumes: [
              RemovalVolume(uuid: UUID().uuidString, name: "Macintosh HD", roles: ["System"])
            ]
          )
        ],
        macOSContainerCeiling: shrunkMacOSSize
      )

      // 1. Exact free-extent start offset reconciles.
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let built = makeValidJournal(
          candidateKind: "free",
          sourceIdentifier: "disk0s2",
          candidateOffset: exactFreeOffset,
          candidateLength: Self.resizeLength,
          planOffset: exactFreeOffset,
          planLength: Self.resizeLength
        )
        let journalURL = try writeJournal(built.data, in: root)
        let outcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
          package: makePackage(in: root, planDigest: built.planDigest),
          workingDirectory: root,
          disks: ReconcilerTestDisks(snapshotValue: freeSnapshot)
        )
        XCTAssertEqual(outcome, .reconciled)
        XCTAssertFalse(FileManager.default.fileExists(atPath: journalURL.path))
      }

      // 2. Plan offset shifted past macOS.end (contained in gap, not exact start) fails closed.
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let shiftedOffset = exactFreeOffset + (1 << 20)
        let shiftedLength = Self.resizeLength - (1 << 20)
        let built = makeValidJournal(
          candidateKind: "free",
          sourceIdentifier: "disk0s2",
          candidateOffset: shiftedOffset,
          candidateLength: shiftedLength,
          planOffset: shiftedOffset,
          planLength: shiftedLength
        )
        let journalURL = try writeJournal(built.data, in: root)
        let outcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
          package: makePackage(in: root, planDigest: built.planDigest),
          workingDirectory: root,
          disks: ReconcilerTestDisks(snapshotValue: freeSnapshot)
        )
        XCTAssertEqual(outcome, .leftInPlace)
        XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))
      }
    }

    func testReturnsNotApplicableWhenJournalDoesNotExist() throws {
      let root = try makeWorkingDirectory()
      defer { try? FileManager.default.removeItem(at: root) }

      let built = makeValidResizeJournal()
      let outcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
        package: makePackage(in: root, planDigest: built.planDigest),
        workingDirectory: root,
        disks: ReconcilerTestDisks(snapshotValue: nil)
      )
      XCTAssertEqual(outcome, .notApplicable)
    }

    func testLeavesJournalInPlaceWhenActiveResizeIsRunningBeforeOrAfterSnapshot() throws {
      // 1. Active before snapshot.
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let built = makeValidResizeJournal()
        let journalURL = try writeJournal(built.data, in: root)
        let disks = ReconcilerTestDisks(
          activeResizeSequence: [true],
          snapshotValue: makeUntouchedResizeSnapshot()
        )
        let outcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
          package: makePackage(in: root, planDigest: built.planDigest),
          workingDirectory: root,
          disks: disks
        )
        XCTAssertEqual(outcome, .leftInPlace)
        XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))
      }

      // 2. Clear before snapshot, becomes active by post-snapshot recheck.
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let built = makeValidResizeJournal()
        let journalURL = try writeJournal(built.data, in: root)
        let disks = ReconcilerTestDisks(
          activeResizeSequence: [false, true],
          snapshotValue: makeUntouchedResizeSnapshot()
        )
        let outcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
          package: makePackage(in: root, planDigest: built.planDigest),
          workingDirectory: root,
          disks: disks
        )
        XCTAssertEqual(outcome, .leftInPlace)
        XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))
      }
    }

    func testLeavesJournalInPlaceWhenContainerHasTrappedSpaceOrNilCeiling() throws {
      for ceiling in [Self.macOSSize - (2 << 30), nil] as [UInt64?] {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let built = makeValidResizeJournal()
        let journalURL = try writeJournal(built.data, in: root)
        var snapshot = makeUntouchedResizeSnapshot()
        snapshot.macOSContainerCeiling = ceiling
        let disks = ReconcilerTestDisks(snapshotValue: snapshot)

        let outcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
          package: makePackage(in: root, planDigest: built.planDigest),
          workingDirectory: root,
          disks: disks
        )

        XCTAssertEqual(outcome, .leftInPlace)
        XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))
      }
    }

    func testLeavesJournalInPlaceWhenMacOSPartitionAlreadyShrank() throws {
      let root = try makeWorkingDirectory()
      defer { try? FileManager.default.removeItem(at: root) }

      let built = makeValidResizeJournal()
      let journalURL = try writeJournal(built.data, in: root)
      var snapshot = makeUntouchedResizeSnapshot()
      let shrunkSize = Self.macOSSize - Self.resizeLength
      snapshot.partitions[1].size = shrunkSize
      snapshot.macOSContainerCeiling = shrunkSize
      let disks = ReconcilerTestDisks(snapshotValue: snapshot)

      let outcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
        package: makePackage(in: root, planDigest: built.planDigest),
        workingDirectory: root,
        disks: disks
      )

      XCTAssertEqual(outcome, .leftInPlace)
      XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))
    }

    func testLeavesJournalInPlaceWhenExtraPartitionExists() throws {
      let root = try makeWorkingDirectory()
      defer { try? FileManager.default.removeItem(at: root) }

      let built = makeValidResizeJournal()
      let journalURL = try writeJournal(built.data, in: root)
      var snapshot = makeUntouchedResizeSnapshot()
      let shrunkSize = Self.macOSSize - 2_500_000_000
      snapshot.partitions[1].size = shrunkSize
      snapshot.macOSContainerCeiling = shrunkSize
      snapshot.partitions.insert(
        RemovalPartition(
          identifier: "disk0s4",
          uuid: UUID().uuidString,
          type: "Apple_APFS",
          offset: Self.macOSOffset + shrunkSize,
          size: 2_500_000_000,
          name: "Omarchy"
        ),
        at: 2
      )
      let disks = ReconcilerTestDisks(snapshotValue: snapshot)

      let outcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
        package: makePackage(in: root, planDigest: built.planDigest),
        workingDirectory: root,
        disks: disks
      )

      XCTAssertEqual(outcome, .leftInPlace)
      XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))
    }

    func testLeavesJournalInPlaceWhenTightNotchCheckpointMatchesViaProductionProbe() throws {
      // Realistic tight-notch geometry evaluated through the real
      // SystemRemovalHostSafetyProbe matcher: postNotchPartitionBytes is
      // 64 MiB (< 1 GiB) shy of Recovery, matching the live snapshot.
      let root = try makeWorkingDirectory()
      defer { try? FileManager.default.removeItem(at: root) }

      let postNotchSize = Self.macOSSize - (64 << 20)
      let checkpoint = InterruptedTightNotchCheckpoint(
        storeUUID: Self.macOSStoreUUID,
        containerUUID: Self.macOSContainerUUID,
        partitionOffset: Self.macOSOffset,
        postNotchPartitionBytes: postNotchSize,
        targetMacOSBytes: Self.macOSSize
      )
      try InstallBootSessionMarker.writeInterruptedTightNotch(checkpoint, in: root)

      var notchedSnapshot = makeUntouchedResizeSnapshot()
      notchedSnapshot.partitions[1].size = postNotchSize
      notchedSnapshot.macOSContainerCeiling = postNotchSize

      let probe = SystemRemovalHostSafetyProbe(workingDirectory: root)
      XCTAssertEqual(
        probe.interruptedTightNotchState(
          macOS: notchedSnapshot.partitions[1],
          target: Self.macOSSize,
          in: notchedSnapshot
        ),
        .matches(checkpoint)
      )

      // Construct a free-space journal matching the 64 MiB notched geometry so
      // only the production tight-notch guard blocks retirement.
      let built = makeValidJournal(
        candidateKind: "free",
        sourceIdentifier: "disk0s2",
        candidateOffset: Self.macOSOffset + postNotchSize,
        candidateLength: 64 << 20,
        planOffset: Self.macOSOffset + postNotchSize,
        planLength: 64 << 20,
        minimumInstallBytes: 32 << 20
      )
      let journalURL = try writeJournal(built.data, in: root)
      let disks = ReconcilerTestDisks(
        snapshotValue: notchedSnapshot,
        safetyProbe: probe
      )

      let outcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
        package: makePackage(in: root, planDigest: built.planDigest),
        workingDirectory: root,
        disks: disks
      )

      XCTAssertEqual(outcome, .leftInPlace)
      XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))

      // Also verify an unreadable tight-notch checkpoint file fails closed.
      let unreadableRoot = try makeWorkingDirectory()
      defer { try? FileManager.default.removeItem(at: unreadableRoot) }
      let corruptFile = unreadableRoot.appendingPathComponent(
        InstallBootSessionMarker.interruptedTightNotchFileName)
      try Data("not-json".utf8).write(to: corruptFile)
      let resizeBuilt = makeValidResizeJournal()
      let resizeJournal = try writeJournal(resizeBuilt.data, in: unreadableRoot)
      let unreadableOutcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
        package: makePackage(in: unreadableRoot, planDigest: resizeBuilt.planDigest),
        workingDirectory: unreadableRoot,
        disks: ReconcilerTestDisks(
          snapshotValue: makeUntouchedResizeSnapshot(),
          safetyProbe: SystemRemovalHostSafetyProbe(workingDirectory: unreadableRoot)
        )
      )
      XCTAssertEqual(unreadableOutcome, .leftInPlace)
      XCTAssertTrue(FileManager.default.fileExists(atPath: resizeJournal.path))
    }

    func testLeavesJournalInPlaceForReplaceOrRepairPlans() throws {
      let identityDigest = Self.sha256(Data("existing-install".utf8))
      let repairManifestDigest = Self.sha256(Data("repair-manifest".utf8))

      // 1. Replace or repair plans with out-of-stage apfs_preparation_started
      //    are unverifiable and fail closed at the helper boundary.
      for (kind, repairDigest) in [
        ("replace", nil as String?),
        ("repair", repairManifestDigest as String?),
      ] {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let built = makeValidJournal(
          candidateKind: kind,
          sourceIdentifier: "disk0s4",
          candidateOffset: Self.resizeOffset,
          candidateLength: Self.resizeLength,
          planOffset: Self.resizeOffset,
          planLength: Self.resizeLength,
          identityDigest: identityDigest,
          repairManifestDigest: repairDigest
        )
        let journalURL = try writeJournal(built.data, in: root)
        let disks = ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())

        XCTAssertThrowsError(
          try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
            package: makePackage(in: root, planDigest: built.planDigest),
            workingDirectory: root,
            disks: disks
          )
        ) { error in
          XCTAssertEqual(
            error as? UncommittedAPFSJournalReconciler.RetirementError,
            .unsafeOrUnverifiableJournal
          )
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))
      }
    }

    func testCandidateSpecificResumeSequencesAndInvalidStageOrdering() throws {
      let identityDigest = Self.sha256(Data("existing-install".utf8))
      let repairManifestDigest = Self.sha256(Data("repair-manifest".utf8))
      let evidenceDigest = Self.sha256(Data("{\"ok\":true}".utf8))

      // 1. Checkpointed Replace journal using `existing_removal_started` -> .notApplicable
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let built = makeValidJournal(
          candidateKind: "replace",
          sourceIdentifier: "disk0s4",
          candidateOffset: Self.resizeOffset,
          candidateLength: Self.resizeLength,
          planOffset: Self.resizeOffset,
          planLength: Self.resizeLength,
          identityDigest: identityDigest,
          trailingRecords: [
            ("event", ["name": "existing_removal_started"]),
            (
              "checkpoint",
              [
                "identifier": "existing-install-removed",
                "phase": "existing_removal",
                "evidence_digest": evidenceDigest,
              ]
            ),
          ]
        )
        let journalURL = try writeJournal(built.data, in: root)
        let outcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
          package: makePackage(in: root, planDigest: built.planDigest),
          workingDirectory: root,
          disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
        )
        XCTAssertEqual(outcome, .notApplicable)
        XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))
      }

      // 2. Checkpointed Repair journal using REPAIR_STAGES -> .notApplicable
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let built = makeValidJournal(
          candidateKind: "repair",
          sourceIdentifier: "disk0s4",
          candidateOffset: Self.resizeOffset,
          candidateLength: Self.resizeLength,
          planOffset: Self.resizeOffset,
          planLength: Self.resizeLength,
          identityDigest: identityDigest,
          repairManifestDigest: repairManifestDigest,
          trailingRecords: [
            ("event", ["name": "existing_install_validation_started"]),
            (
              "checkpoint",
              [
                "identifier": "existing-install-validated",
                "phase": "preflight",
                "evidence_digest": evidenceDigest,
              ]
            ),
          ]
        )
        let journalURL = try writeJournal(built.data, in: root)
        let outcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
          package: makePackage(in: root, planDigest: built.planDigest),
          workingDirectory: root,
          disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
        )
        XCTAssertEqual(outcome, .notApplicable)
        XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))
      }

      // 2b. Later Repair retryable interruption and full `installed` completion -> .notApplicable
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let repairRetryBuilt = makeValidJournal(
          candidateKind: "repair",
          sourceIdentifier: "disk0s4",
          candidateOffset: Self.resizeOffset,
          candidateLength: Self.resizeLength,
          planOffset: Self.resizeOffset,
          planLength: Self.resizeLength,
          identityDigest: identityDigest,
          repairManifestDigest: repairManifestDigest,
          trailingRecords: [
            ("event", ["name": "existing_install_validation_started"]),
            (
              "checkpoint",
              [
                "identifier": "existing-install-validated",
                "phase": "preflight",
                "evidence_digest": evidenceDigest,
              ]
            ),
            ("event", ["name": "repair_content_write_started"]),
            (
              "checkpoint",
              [
                "identifier": "repair-content-written",
                "phase": "stub_and_esp",
                "evidence_digest": evidenceDigest,
              ]
            ),
            ("event", ["name": "repair_readback_validation_started"]),
          ]
        )
        let retryJournalURL = try writeJournal(repairRetryBuilt.data, in: root)
        let retryOutcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
          package: makePackage(in: root, planDigest: repairRetryBuilt.planDigest),
          workingDirectory: root,
          disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
        )
        XCTAssertEqual(retryOutcome, .notApplicable)
        XCTAssertTrue(FileManager.default.fileExists(atPath: retryJournalURL.path))

        let completedRoot = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: completedRoot) }

        let repairCompletedBuilt = makeValidJournal(
          candidateKind: "repair",
          sourceIdentifier: "disk0s4",
          candidateOffset: Self.resizeOffset,
          candidateLength: Self.resizeLength,
          planOffset: Self.resizeOffset,
          planLength: Self.resizeLength,
          identityDigest: identityDigest,
          repairManifestDigest: repairManifestDigest,
          trailingRecords: [
            ("event", ["name": "existing_install_validation_started"]),
            (
              "checkpoint",
              [
                "identifier": "existing-install-validated",
                "phase": "preflight",
                "evidence_digest": evidenceDigest,
              ]
            ),
            ("event", ["name": "repair_content_write_started"]),
            (
              "checkpoint",
              [
                "identifier": "repair-content-written",
                "phase": "stub_and_esp",
                "evidence_digest": evidenceDigest,
              ]
            ),
            ("event", ["name": "repair_readback_validation_started"]),
            (
              "checkpoint",
              [
                "identifier": "repair-content-validated",
                "phase": "awaiting_recovery",
                "evidence_digest": evidenceDigest,
              ]
            ),
            ("event", ["name": "repair_boot_policy_authorization_started"]),
            (
              "checkpoint",
              [
                "identifier": "repair-boot-policy-authorized",
                "phase": "boot_policy",
                "evidence_digest": evidenceDigest,
              ]
            ),
            ("completion", ["outcome": "installed"]),
          ]
        )
        let completedJournalURL = try writeJournal(repairCompletedBuilt.data, in: completedRoot)
        let completedOutcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
          package: makePackage(in: completedRoot, planDigest: repairCompletedBuilt.planDigest),
          workingDirectory: completedRoot,
          disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
        )
        XCTAssertEqual(completedOutcome, .notApplicable)
        XCTAssertTrue(FileManager.default.fileExists(atPath: completedJournalURL.path))
      }

      // 3. Retryable `recovery_handoff_started` interruption -> .notApplicable
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let built = makeValidJournal(
          candidateKind: "resize",
          sourceIdentifier: "disk0s2",
          candidateOffset: Self.macOSOffset,
          candidateLength: Self.macOSSize,
          planOffset: Self.resizeOffset,
          planLength: Self.resizeLength,
          trailingRecords: [
            ("event", ["name": "apfs_preparation_started"]),
            (
              "checkpoint",
              [
                "identifier": "apfs-target-prepared",
                "phase": "apfs_preparation",
                "evidence_digest": evidenceDigest,
              ]
            ),
            ("event", ["name": "stub_and_esp_started"]),
            (
              "checkpoint",
              [
                "identifier": "stub-and-esp-installed",
                "phase": "stub_and_esp",
                "evidence_digest": evidenceDigest,
              ]
            ),
            ("event", ["name": "recovery_handoff_started"]),
          ]
        )
        let journalURL = try writeJournal(built.data, in: root)
        let outcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
          package: makePackage(in: root, planDigest: built.planDigest),
          workingDirectory: root,
          disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
        )
        XCTAssertEqual(outcome, .notApplicable)
        XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))
      }

      // 4. Checkpoint without corresponding intent -> throws unsafeOrUnverifiableJournal
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let built = makeValidJournal(
          candidateKind: "resize",
          sourceIdentifier: "disk0s2",
          candidateOffset: Self.macOSOffset,
          candidateLength: Self.macOSSize,
          planOffset: Self.resizeOffset,
          planLength: Self.resizeLength,
          trailingRecords: [
            (
              "checkpoint",
              [
                "identifier": "apfs-target-prepared",
                "phase": "apfs_preparation",
                "evidence_digest": evidenceDigest,
              ]
            )
          ]
        )
        let journalURL = try writeJournal(built.data, in: root)
        XCTAssertThrowsError(
          try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
            package: makePackage(in: root, planDigest: built.planDigest),
            workingDirectory: root,
            disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
          )
        ) { error in
          XCTAssertEqual(
            error as? UncommittedAPFSJournalReconciler.RetirementError,
            .unsafeOrUnverifiableJournal
          )
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))
      }

      // 5. Completion missing required checkpoints -> throws unsafeOrUnverifiableJournal
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let built = makeValidJournal(
          candidateKind: "resize",
          sourceIdentifier: "disk0s2",
          candidateOffset: Self.macOSOffset,
          candidateLength: Self.macOSSize,
          planOffset: Self.resizeOffset,
          planLength: Self.resizeLength,
          trailingRecords: [
            ("completion", ["outcome": "awaiting_recovery"])
          ]
        )
        let journalURL = try writeJournal(built.data, in: root)
        XCTAssertThrowsError(
          try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
            package: makePackage(in: root, planDigest: built.planDigest),
            workingDirectory: root,
            disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
          )
        ) { error in
          XCTAssertEqual(
            error as? UncommittedAPFSJournalReconciler.RetirementError,
            .unsafeOrUnverifiableJournal
          )
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))
      }
    }

    func testRejectsForgedOrEmptyInventoryTranscript() throws {
      let root = try makeWorkingDirectory()
      defer { try? FileManager.default.removeItem(at: root) }

      let fakeDigest = String(repeating: "a", count: 64)
      let forgedLines = [
        Self.jsonLine([
          "schema_version": 1,
          "sequence": 1,
          "type": "inspection",
          "payload": ["device_identifier": Self.deviceIdentifier, "support": "supported"],
        ]),
        Self.jsonLine([
          "schema_version": 1,
          "sequence": 2,
          "type": "inventory",
          "payload": [
            "candidates": [],
            "layout_digest": "sha256:\(String(repeating: "1", count: 64))",
            "system_store_identifier": Self.storeIdentifier,
          ],
        ]),
        Self.jsonLine([
          "schema_version": 1,
          "sequence": 3,
          "type": "plan",
          "payload": [
            "candidate_kind": "resize",
            "device_identifier": Self.deviceIdentifier,
            "engine_digest": "sha256:\(String(repeating: "2", count: 64))",
            "engine_version": "0.9.2-omarchy.20261210.011d17428953",
            "layout_digest": "sha256:\(String(repeating: "1", count: 64))",
            "length_bytes": Self.resizeLength,
            "metadata_digest": "sha256:\(String(repeating: "3", count: 64))",
            "offset_bytes": Self.resizeOffset,
            "payload_digest": "sha256:\(String(repeating: "4", count: 64))",
            "plan_digest": fakeDigest,
            "required_human_steps": ["Finish setup in Recovery"],
            "source_identifier": "disk0s2",
            "store_identifier": Self.storeIdentifier,
          ],
        ]),
        Self.jsonLine([
          "schema_version": 1,
          "sequence": 4,
          "type": "event",
          "payload": ["name": "apfs_preparation_started", "plan_digest": fakeDigest],
        ]),
      ]
      let journalURL = try writeJournal(
        Data((forgedLines.joined(separator: "\n") + "\n").utf8), in: root)

      XCTAssertThrowsError(
        try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
          package: makePackage(in: root, planDigest: fakeDigest),
          workingDirectory: root,
          disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
        )
      ) { error in
        XCTAssertEqual(
          error as? UncommittedAPFSJournalReconciler.RetirementError,
          .unsafeOrUnverifiableJournal
        )
      }
      XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))
    }

    func testDistinguishesCheckpointedResumeFromInterruptedCheckpointEvidence() throws {
      // 1. Journal already has an apfs-target-prepared checkpoint line + matching
      //    evidence digest (confirmed normal resume -> .notApplicable).
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let built = makeValidResizeJournal()
        let evidenceBytes = Data("{\"uuid\":\"stub\"}".utf8)
        let evidenceDigest = Self.sha256(evidenceBytes)
        var data = built.data
        let checkpointLine =
          Self.jsonLine([
            "schema_version": 1,
            "sequence": 5,
            "type": "checkpoint",
            "payload": [
              "evidence_digest": evidenceDigest,
              "identifier": "apfs-target-prepared",
              "phase": "apfs_preparation",
              "plan_digest": built.planDigest,
            ],
          ]) + "\n"
        data.append(Data(checkpointLine.utf8))
        let journalURL = try writeJournal(data, in: root)
        let companionURL = URL(fileURLWithPath: journalURL.path + ".apfs-target-prepared.evidence")
        try evidenceBytes.write(to: companionURL)

        let outcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
          package: makePackage(in: root, planDigest: built.planDigest),
          workingDirectory: root,
          disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
        )
        XCTAssertEqual(outcome, .notApplicable)
        XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))
      }

      // 2. 4-record apfs_preparation_started journal WITH orphaned
      //    `.apfs-target-prepared.evidence` (engine persisted evidence before
      //    checkpoint append failed -> ambiguous mutation state -> .leftInPlace!).
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let built = makeValidResizeJournal()
        let journalURL = try writeJournal(built.data, in: root)
        let companionURL = URL(fileURLWithPath: journalURL.path + ".apfs-target-prepared.evidence")
        try Data("{\"uuid\":\"stub\"}".utf8).write(to: companionURL)

        let outcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
          package: makePackage(in: root, planDigest: built.planDigest),
          workingDirectory: root,
          disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
        )
        XCTAssertEqual(outcome, .leftInPlace)
        XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))
      }

      // 3. Truncated 5th checkpoint line + orphaned evidence is unverifiable and
      //    throws at the helper boundary without clearing markers or executing.
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let built = makeValidResizeJournal()
        var truncated = built.data
        truncated.append(Data("{\"schema_version\":1,\"sequence\":5,\"type\":\"check".utf8))
        let journalURL = try writeJournal(truncated, in: root)
        let companionURL = URL(fileURLWithPath: journalURL.path + ".apfs-target-prepared.evidence")
        try Data("{\"uuid\":\"stub\"}".utf8).write(to: companionURL)

        XCTAssertThrowsError(
          try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
            package: makePackage(in: root, planDigest: built.planDigest),
            workingDirectory: root,
            disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
          )
        ) { error in
          XCTAssertEqual(
            error as? UncommittedAPFSJournalReconciler.RetirementError,
            .unsafeOrUnverifiableJournal
          )
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))
      }
    }

    func testRejectsFIFOJournalWithoutBlocking() throws {
      let root = try makeWorkingDirectory()
      defer { try? FileManager.default.removeItem(at: root) }

      let journalsDir = root.appendingPathComponent("execution-journals", isDirectory: true)
      try FileManager.default.createDirectory(
        at: journalsDir,
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
      let fifoURL = journalsDir.appendingPathComponent("\(Self.bindingHex).jsonl")
      XCTAssertEqual(Darwin.mkfifo(fifoURL.path, 0o600), 0)

      let built = makeValidResizeJournal()
      XCTAssertThrowsError(
        try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
          package: makePackage(in: root, planDigest: built.planDigest),
          workingDirectory: root,
          disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
        )
      ) { error in
        XCTAssertEqual(
          error as? UncommittedAPFSJournalReconciler.RetirementError,
          .unsafeOrUnverifiableJournal
        )
      }
    }

    func testLeavesJournalInPlaceWhenAddPartitionOrUpdatePrebootIsActive() throws {
      let activeAddPartitionPS = """
          1 Mon Dec 14 10:00:00 2026 /sbin/launchd
        420 Mon Dec 14 10:05:00 2026 /usr/sbin/diskutil addPartition disk0s2 apfs Omarchy 2500000000
        """
      let activeQuietAddPartitionPS = """
          1 Mon Dec 14 10:00:00 2026 /sbin/launchd
        421 Mon Dec 14 10:05:00 2026 diskutil quiet addPartition disk0s2 apfs Omarchy 2500000000
        """
      let activeUpdatePrebootPS = """
          1 Mon Dec 14 10:00:00 2026 /sbin/launchd
        422 Mon Dec 14 10:05:00 2026 /usr/sbin/diskutil apfs updatePreboot /
        """
      let readOnlyDiskutilPS = """
          1 Mon Dec 14 10:00:00 2026 /sbin/launchd
        423 Mon Dec 14 10:05:00 2026 /usr/sbin/diskutil list -plist
        424 Mon Dec 14 10:05:00 2026 /usr/sbin/diskutil apfs resizeContainer disk0s2 limits
        """

      let shrunkMacOSSize = Self.macOSSize - Self.resizeLength
      let exactFreeOffset = Self.macOSOffset + shrunkMacOSSize
      let freeSnapshot = RemovalSnapshot(
        disk: Self.storeIdentifier,
        devicePath: "/dev/\(Self.storeIdentifier)",
        diskSize: Self.diskSize,
        macOSStoreUUID: Self.macOSStoreUUID,
        macOSContainerUUID: Self.macOSContainerUUID,
        partitions: [
          RemovalPartition(
            identifier: "disk0s1", uuid: Self.iscUUID, type: "Apple_APFS_ISC",
            offset: Self.iscOffset, size: Self.iscSize, name: ""),
          RemovalPartition(
            identifier: "disk0s2", uuid: Self.macOSStoreUUID, type: "Apple_APFS",
            offset: Self.macOSOffset, size: shrunkMacOSSize, name: ""),
          RemovalPartition(
            identifier: "disk0s3", uuid: Self.recoveryUUID, type: "Apple_APFS_Recovery",
            offset: Self.recoveryOffset, size: Self.recoverySize, name: ""),
        ],
        containers: [
          RemovalContainer(
            uuid: Self.macOSContainerUUID,
            storeUUID: Self.macOSStoreUUID,
            volumes: [
              RemovalVolume(uuid: UUID().uuidString, name: "Macintosh HD", roles: ["System"])
            ]
          )
        ],
        macOSContainerCeiling: shrunkMacOSSize
      )

      for psOutput in [activeAddPartitionPS, activeQuietAddPartitionPS, activeUpdatePrebootPS] {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let built = makeValidJournal(
          candidateKind: "free",
          sourceIdentifier: "disk0s2",
          candidateOffset: exactFreeOffset,
          candidateLength: Self.resizeLength,
          planOffset: exactFreeOffset,
          planLength: Self.resizeLength
        )
        let journalURL = try writeJournal(built.data, in: root)
        let detector = ActiveAPFSResizeDetector(runPS: { psOutput })
        XCTAssertFalse(detector.hasActiveResizeProcess())
        XCTAssertTrue(detector.hasActiveAPFSPreparationProcess())

        let probe = SystemRemovalHostSafetyProbe(
          workingDirectory: root,
          activeResizeDetector: detector
        )
        let outcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
          package: makePackage(in: root, planDigest: built.planDigest),
          workingDirectory: root,
          disks: ReconcilerTestDisks(
            snapshotValue: freeSnapshot,
            safetyProbe: probe
          )
        )
        XCTAssertEqual(outcome, .leftInPlace)
        XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))
      }

      // Benign read-only diskutil commands must still allow free-space retirement.
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let built = makeValidJournal(
          candidateKind: "free",
          sourceIdentifier: "disk0s2",
          candidateOffset: exactFreeOffset,
          candidateLength: Self.resizeLength,
          planOffset: exactFreeOffset,
          planLength: Self.resizeLength
        )
        let journalURL = try writeJournal(built.data, in: root)
        let detector = ActiveAPFSResizeDetector(runPS: { readOnlyDiskutilPS })
        XCTAssertFalse(detector.hasActiveAPFSPreparationProcess())

        let probe = SystemRemovalHostSafetyProbe(
          workingDirectory: root,
          activeResizeDetector: detector
        )
        let outcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
          package: makePackage(in: root, planDigest: built.planDigest),
          workingDirectory: root,
          disks: ReconcilerTestDisks(
            snapshotValue: freeSnapshot,
            safetyProbe: probe
          )
        )
        XCTAssertEqual(outcome, .reconciled)
        XCTAssertFalse(FileManager.default.fileExists(atPath: journalURL.path))
      }
    }

    func testEmptyZeroByteJournalReturnsNotApplicableAndRecordsBootMarkerInSubmit() async throws {
      let fixture = try makeSubmitFixture()
      defer { try? FileManager.default.removeItem(at: fixture.root) }

      let emptyJournal = try writeJournal(
        Data(),
        filename: "\(fixture.bindingHex).jsonl",
        in: fixture.destination
      )
      XCTAssertEqual(
        try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
          package: makePackage(
            in: fixture.destination,
            planDigest: fixture.planDigest,
            bindingDigest: "sha256:\(fixture.bindingHex)"
          ),
          workingDirectory: fixture.destination,
          disks: ReconcilerTestDisks(snapshotValue: nil)
        ),
        .notApplicable
      )

      let expectedBootUUID = "11223344-5566-7788-99AA-BBCCDDEEFF00"
      let sawBootMarkerAtExec = LockedFlag()
      let server = ClosedEngineHelperServer(
        workingDirectory: fixture.destination,
        executor: SubmitCheckExecutor {
          let marker = InstallBootSessionMarker.read(in: fixture.destination)
          sawBootMarkerAtExec.set(marker == .present(expectedBootUUID))
          return fixture.transcript
        },
        credentialValidator: ReconcilerAcceptingCredentials(),
        removalDisks: ReconcilerTestDisks(snapshotValue: nil),
        removalAdminValidator: { _ in },
        currentBootSessionUUID: { expectedBootUUID }
      )
      let handle = try openDirectory(fixture.stagedPackage)
      defer { try? handle.close() }

      _ = try await server.submit(
        packageDirectory: handle,
        authorization: try MachineOwnerAuthorization(
          username: "owner", password: Data("password".utf8)),
        operation: .install
      )
      XCTAssertTrue(
        sawBootMarkerAtExec.value,
        "Empty 0-byte journal retry must record current boot-session UUID before executor runs"
      )
      XCTAssertTrue(FileManager.default.fileExists(atPath: emptyJournal.path))
    }

    func testHelperSubmitPreservesRecoveryEvidenceOnOrphanedCheckpointEvidence() async throws {
      let fixture = try makeSubmitFixture()
      defer { try? FileManager.default.removeItem(at: fixture.root) }

      let journalURL = try writeJournal(
        fixture.uncommittedJournal,
        filename: "\(fixture.bindingHex).jsonl",
        in: fixture.destination
      )
      let evidenceURL = URL(fileURLWithPath: journalURL.path + ".apfs-target-prepared.evidence")
      try Data("{\"uuid\":\"stub\"}".utf8).write(to: evidenceURL)

      let priorBootUUID = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"
      try InstallBootSessionMarker.write(uuid: priorBootUUID, in: fixture.destination)
      let observation = TrappedSpaceObservation(
        bootSessionUUID: priorBootUUID,
        storeUUID: Self.macOSStoreUUID,
        containerUUID: Self.macOSContainerUUID,
        partitionOffset: Self.macOSOffset,
        partitionBytes: Self.macOSSize,
        containerCeilingBytes: Self.macOSSize - (2 << 30),
        observedAtUnixSeconds: Date().timeIntervalSince1970 - 600
      )
      try InstallBootSessionMarker.writeTrappedObservation(observation, in: fixture.destination)

      let server = ClosedEngineHelperServer(
        workingDirectory: fixture.destination,
        executor: SubmitCheckExecutor {
          throw PinnedAsahiEngineExecutionError.engineFailed(
            EngineFailureReport(
              notice: EngineFailureNotice(
                reason: .unclassified,
                exitStatus: 1,
                diskUnchanged: false,
                summary: "AmbiguousMutationState"
              ),
              redactedStandardErrorTail: "AmbiguousMutationState"
            )
          )
        },
        credentialValidator: ReconcilerAcceptingCredentials(),
        removalDisks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot()),
        removalAdminValidator: { _ in },
        currentBootSessionUUID: { "FFFFFFFF-1111-2222-3333-444444444444" }
      )
      let handle = try openDirectory(fixture.stagedPackage)
      defer { try? handle.close() }

      do {
        _ = try await server.submit(
          packageDirectory: handle,
          authorization: try MachineOwnerAuthorization(
            username: "owner", password: Data("password".utf8)),
          operation: .install
        )
        XCTFail("Expected ambiguous orphaned-evidence journal to refuse and propagate engine error")
      } catch is PinnedAsahiEngineExecutionError {
        // Expected.
      }

      XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))
      XCTAssertEqual(
        InstallBootSessionMarker.read(in: fixture.destination),
        .present(priorBootUUID)
      )
      if case .present(let keptObs, _) = InstallBootSessionMarker.readTrappedObservation(
        in: fixture.destination)
      {
        XCTAssertEqual(keptObs, observation)
      } else {
        XCTFail("Trapped-space observation must survive orphaned-evidence refusal")
      }
    }

    func testHelperSubmitBlocksEmptyJournalWithOrphanedEvidenceAndPreservesMarkers() async throws {
      let fixture = try makeSubmitFixture()
      defer { try? FileManager.default.removeItem(at: fixture.root) }

      let emptyJournal = try writeJournal(
        Data(),
        filename: "\(fixture.bindingHex).jsonl",
        in: fixture.destination
      )
      let evidenceURL = URL(fileURLWithPath: emptyJournal.path + ".apfs-target-prepared.evidence")
      try Data("{\"uuid\":\"stub\"}".utf8).write(to: evidenceURL)

      let priorBootUUID = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"
      try InstallBootSessionMarker.write(uuid: priorBootUUID, in: fixture.destination)
      let observation = TrappedSpaceObservation(
        bootSessionUUID: priorBootUUID,
        storeUUID: Self.macOSStoreUUID,
        containerUUID: Self.macOSContainerUUID,
        partitionOffset: Self.macOSOffset,
        partitionBytes: Self.macOSSize,
        containerCeilingBytes: Self.macOSSize - (2 << 30),
        observedAtUnixSeconds: Date().timeIntervalSince1970 - 600
      )
      try InstallBootSessionMarker.writeTrappedObservation(observation, in: fixture.destination)
      let tightCheckpoint = InterruptedTightNotchCheckpoint(
        storeUUID: Self.macOSStoreUUID,
        containerUUID: Self.macOSContainerUUID,
        partitionOffset: Self.macOSOffset,
        postNotchPartitionBytes: Self.macOSSize - (64 << 20),
        targetMacOSBytes: Self.macOSSize
      )
      try InstallBootSessionMarker.writeInterruptedTightNotch(
        tightCheckpoint, in: fixture.destination)

      let executorCalled = LockedFlag()
      let server = ClosedEngineHelperServer(
        workingDirectory: fixture.destination,
        executor: SubmitCheckExecutor {
          executorCalled.set(true)
          return fixture.transcript
        },
        credentialValidator: ReconcilerAcceptingCredentials(),
        removalDisks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot()),
        removalAdminValidator: { _ in },
        currentBootSessionUUID: { "FFFFFFFF-1111-2222-3333-444444444444" }
      )
      let handle = try openDirectory(fixture.stagedPackage)
      defer { try? handle.close() }

      do {
        _ = try await server.submit(
          packageDirectory: handle,
          authorization: try MachineOwnerAuthorization(
            username: "owner", password: Data("password".utf8)),
          operation: .install
        )
        XCTFail("Empty journal with orphaned evidence must fail closed at the helper boundary")
      } catch {
        XCTAssertEqual(error as? ClosedEngineHelperError, .earlierInstallRecordUncleared)
      }
      XCTAssertFalse(executorCalled.value)
      XCTAssertEqual(
        InstallBootSessionMarker.read(in: fixture.destination),
        .present(priorBootUUID)
      )
      if case .present(let keptObs, _) = InstallBootSessionMarker.readTrappedObservation(
        in: fixture.destination)
      {
        XCTAssertEqual(keptObs, observation)
      } else {
        XCTFail("Trapped-space observation must survive helper-level refusal")
      }
      XCTAssertEqual(
        InstallBootSessionMarker.readInterruptedTightNotch(in: fixture.destination),
        .present(tightCheckpoint)
      )
    }

    func testHelperSubmitFailsClosedIfBootMarkerWriteFailsAfterReconciliation() async throws {
      let fixture = try makeSubmitFixture()
      defer { try? FileManager.default.removeItem(at: fixture.root) }

      let journalURL = try writeJournal(
        fixture.uncommittedJournal,
        filename: "\(fixture.bindingHex).jsonl",
        in: fixture.destination
      )
      // Block writing last-install-boot-session with a directory of the same name.
      let blockingDir = fixture.destination.appendingPathComponent(
        InstallBootSessionMarker.fileName, isDirectory: true)
      try FileManager.default.createDirectory(at: blockingDir, withIntermediateDirectories: false)

      let executorCalled = LockedFlag()
      let server = ClosedEngineHelperServer(
        workingDirectory: fixture.destination,
        executor: SubmitCheckExecutor {
          executorCalled.set(true)
          return fixture.transcript
        },
        credentialValidator: ReconcilerAcceptingCredentials(),
        removalDisks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot()),
        removalAdminValidator: { _ in },
        currentBootSessionUUID: { "11223344-5566-7788-99AA-BBCCDDEEFF00" }
      )
      let handle = try openDirectory(fixture.stagedPackage)
      defer { try? handle.close() }

      do {
        _ = try await server.submit(
          packageDirectory: handle,
          authorization: try MachineOwnerAuthorization(
            username: "owner", password: Data("password".utf8)),
          operation: .install
        )
        XCTFail("Boot marker write failure after reconciliation must fail closed")
      } catch {
        XCTAssertEqual(error as? ClosedEngineHelperError, .bootSessionUnavailable)
      }
      XCTAssertFalse(executorCalled.value)
      XCTAssertFalse(
        FileManager.default.fileExists(atPath: journalURL.path),
        "Reconciliation committed retirement before boot-marker write failed"
      )
      let retiredDir = fixture.destination.appendingPathComponent(
        "retired-execution-journals", isDirectory: true)
      let archivedDirs = try FileManager.default.contentsOfDirectory(
        at: retiredDir, includingPropertiesForKeys: nil)
      XCTAssertEqual(archivedDirs.count, 1)
      XCTAssertEqual(
        try Data(contentsOf: archivedDirs[0].appendingPathComponent("\(fixture.bindingHex).jsonl")),
        fixture.uncommittedJournal
      )
    }

    func testLeavesJournalInPlaceOnPlanDigestMismatchStoreMismatchOrSnapshotFailure() throws {
      let built = makeValidResizeJournal()

      // 1. Plan digest mismatch
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let journalURL = try writeJournal(built.data, in: root)
        let wrongPlanDigest = String(repeating: "f", count: 64)
        let outcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
          package: makePackage(in: root, planDigest: wrongPlanDigest),
          workingDirectory: root,
          disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
        )
        XCTAssertEqual(outcome, .leftInPlace)
        XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))
      }

      // 2. Store identifier mismatch
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let journalURL = try writeJournal(built.data, in: root)
        let outcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
          package: makePackage(
            in: root, planDigest: built.planDigest, storeIdentifier: "disk1"),
          workingDirectory: root,
          disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
        )
        XCTAssertEqual(outcome, .leftInPlace)
        XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))
      }

      // 3. Snapshot throws
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let journalURL = try writeJournal(built.data, in: root)
        let outcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
          package: makePackage(in: root, planDigest: built.planDigest),
          workingDirectory: root,
          disks: ReconcilerTestDisks(snapshotValue: nil)
        )
        XCTAssertEqual(outcome, .leftInPlace)
        XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))
      }
    }

    func testRejectsGroupReadableOrSymlinkJournalAndSymlinkPerformanceCompanion() throws {
      let built = makeValidResizeJournal()

      // 1. Group-readable journal (0o640) throws unverifiable error at helper boundary.
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let journalURL = try writeJournal(built.data, in: root, permissions: 0o640)
        XCTAssertThrowsError(
          try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
            package: makePackage(in: root, planDigest: built.planDigest),
            workingDirectory: root,
            disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
          )
        ) { error in
          XCTAssertEqual(
            error as? UncommittedAPFSJournalReconciler.RetirementError,
            .unsafeOrUnverifiableJournal
          )
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))
      }

      // 2. Symlinked journal throws unverifiable error at helper boundary.
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let target = root.appendingPathComponent("outside.jsonl")
        try built.data.write(to: target)
        let journalsDir = root.appendingPathComponent("execution-journals", isDirectory: true)
        try FileManager.default.createDirectory(
          at: journalsDir,
          withIntermediateDirectories: false,
          attributes: [.posixPermissions: 0o700]
        )
        let symlink = journalsDir.appendingPathComponent("\(Self.bindingHex).jsonl")
        try FileManager.default.createSymbolicLink(at: symlink, withDestinationURL: target)

        XCTAssertThrowsError(
          try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
            package: makePackage(in: root, planDigest: built.planDigest),
            workingDirectory: root,
            disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
          )
        ) { error in
          XCTAssertEqual(
            error as? UncommittedAPFSJournalReconciler.RetirementError,
            .unsafeOrUnverifiableJournal
          )
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: target.path))
      }

      // 3. Symlinked performance companion throws during atomic retirement without moving journal,
      //    and removing the bad companion lets a subsequent retry retire cleanly.
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }

        let journalURL = try writeJournal(built.data, in: root)
        let outside = root.appendingPathComponent("outside-perf.jsonl")
        try Data("{}".utf8).write(to: outside)
        let symlinkPerf = URL(
          fileURLWithPath: journalURL.path
            + UncommittedAPFSJournalReconciler.performanceCompanionSuffix)
        try FileManager.default.createSymbolicLink(at: symlinkPerf, withDestinationURL: outside)

        XCTAssertThrowsError(
          try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
            package: makePackage(in: root, planDigest: built.planDigest),
            workingDirectory: root,
            disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
          )
        )
        XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))

        try FileManager.default.removeItem(at: symlinkPerf)
        let retryOutcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
          package: makePackage(in: root, planDigest: built.planDigest),
          workingDirectory: root,
          disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
        )
        XCTAssertEqual(retryOutcome, .reconciled)
        XCTAssertFalse(FileManager.default.fileExists(atPath: journalURL.path))
      }
    }

    func testHelperSubmitRetiresStaleJournalWithPerformanceLogAndGuardsBootAndRecoveryEvidence()
      async throws
    {
      let fixture = try makeSubmitFixture()
      defer { try? FileManager.default.removeItem(at: fixture.root) }

      let journalURL = try writeJournal(
        fixture.uncommittedJournal,
        filename: "\(fixture.bindingHex).jsonl",
        in: fixture.destination
      )
      let perfURL = URL(
        fileURLWithPath: journalURL.path
          + UncommittedAPFSJournalReconciler.performanceCompanionSuffix)
      try Data("{\"stage\":\"prepare_target\"}\n".utf8).write(to: perfURL)
      try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: perfURL.path)

      // 1. Unavailable boot-session UUID must fail before retiring the journal.
      do {
        let server = ClosedEngineHelperServer(
          workingDirectory: fixture.destination,
          executor: SubmitCheckExecutor { fixture.transcript },
          credentialValidator: ReconcilerAcceptingCredentials(),
          removalDisks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot()),
          removalAdminValidator: { _ in },
          currentBootSessionUUID: { nil }
        )
        let handle = try openDirectory(fixture.stagedPackage)
        defer { try? handle.close() }
        do {
          _ = try await server.submit(
            packageDirectory: handle,
            authorization: try MachineOwnerAuthorization(
              username: "owner", password: Data("password".utf8)),
            operation: .install
          )
          XCTFail("Missing boot session UUID must fail closed before reconciliation")
        } catch {
          XCTAssertEqual(error as? ClosedEngineHelperError, .bootSessionUnavailable)
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))
      }

      // 2. When reconciliation refuses (trapped space / tight-notch), prior
      //    recovery markers must survive untouched.
      do {
        let priorBootUUID = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"
        try InstallBootSessionMarker.write(uuid: priorBootUUID, in: fixture.destination)
        let observation = TrappedSpaceObservation(
          bootSessionUUID: priorBootUUID,
          storeUUID: Self.macOSStoreUUID,
          containerUUID: Self.macOSContainerUUID,
          partitionOffset: Self.macOSOffset,
          partitionBytes: Self.macOSSize,
          containerCeilingBytes: Self.macOSSize - (2 << 30),
          observedAtUnixSeconds: Date().timeIntervalSince1970 - 600
        )
        try InstallBootSessionMarker.writeTrappedObservation(observation, in: fixture.destination)
        let tightCheckpoint = InterruptedTightNotchCheckpoint(
          storeUUID: Self.macOSStoreUUID,
          containerUUID: Self.macOSContainerUUID,
          partitionOffset: Self.macOSOffset,
          postNotchPartitionBytes: Self.macOSSize - (64 << 20),
          targetMacOSBytes: Self.macOSSize
        )
        try InstallBootSessionMarker.writeInterruptedTightNotch(
          tightCheckpoint, in: fixture.destination)

        var trappedSnapshot = makeUntouchedResizeSnapshot()
        trappedSnapshot.macOSContainerCeiling = Self.macOSSize - (2 << 30)
        let server = ClosedEngineHelperServer(
          workingDirectory: fixture.destination,
          executor: SubmitCheckExecutor {
            throw PinnedAsahiEngineExecutionError.engineFailed(
              EngineFailureReport(
                notice: EngineFailureNotice(
                  reason: .unclassified,
                  exitStatus: 1,
                  diskUnchanged: false,
                  summary: "AmbiguousMutationState: apfs_preparation_started"
                ),
                redactedStandardErrorTail: "AmbiguousMutationState"
              )
            )
          },
          credentialValidator: ReconcilerAcceptingCredentials(),
          removalDisks: ReconcilerTestDisks(snapshotValue: trappedSnapshot),
          removalAdminValidator: { _ in },
          currentBootSessionUUID: { "FFFFFFFF-1111-2222-3333-444444444444" }
        )
        let handle = try openDirectory(fixture.stagedPackage)
        defer { try? handle.close() }
        do {
          _ = try await server.submit(
            packageDirectory: handle,
            authorization: try MachineOwnerAuthorization(
              username: "owner", password: Data("password".utf8)),
            operation: .install
          )
          XCTFail("Expected trapped-space refusal to keep journal and propagate engine error")
        } catch is PinnedAsahiEngineExecutionError {
          // Expected.
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))
        XCTAssertEqual(
          InstallBootSessionMarker.read(in: fixture.destination),
          .present(priorBootUUID)
        )
        if case .present(let keptObs, _) = InstallBootSessionMarker.readTrappedObservation(
          in: fixture.destination)
        {
          XCTAssertEqual(keptObs, observation)
        } else {
          XCTFail("Trapped-space observation must be preserved on reconciliation refusal")
        }
        XCTAssertEqual(
          InstallBootSessionMarker.readInterruptedTightNotch(in: fixture.destination),
          .present(tightCheckpoint)
        )
        // Clean up the recovery markers for the next sub-case.
        try InstallBootSessionMarker.clearTrappedObservation(in: fixture.destination)
        try InstallBootSessionMarker.clearInterruptedTightNotch(in: fixture.destination)
      }

      // 3. Retirement I/O failure fails closed with earlierInstallRecordUncleared
      //    and never invokes executor.
      do {
        let retiredCollision = fixture.destination.appendingPathComponent(
          "retired-execution-journals", isDirectory: false)
        try Data("blocking file".utf8).write(to: retiredCollision)
        let blockedExecutorCalled = LockedFlag()
        let blockedServer = ClosedEngineHelperServer(
          workingDirectory: fixture.destination,
          executor: SubmitCheckExecutor {
            blockedExecutorCalled.set(true)
            return fixture.transcript
          },
          credentialValidator: ReconcilerAcceptingCredentials(),
          removalDisks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot()),
          removalAdminValidator: { _ in }
        )
        let blockedHandle = try openDirectory(fixture.stagedPackage)
        defer { try? blockedHandle.close() }
        do {
          _ = try await blockedServer.submit(
            packageDirectory: blockedHandle,
            authorization: try MachineOwnerAuthorization(
              username: "owner", password: Data("password".utf8)),
            operation: .install
          )
          XCTFail("Retirement I/O failure must fail closed")
        } catch {
          XCTAssertEqual(error as? ClosedEngineHelperError, .earlierInstallRecordUncleared)
        }
        XCTAssertFalse(blockedExecutorCalled.value)
        try FileManager.default.removeItem(at: retiredCollision)
      }

      // 4. Untouched disk reconciles both journal and .performance.jsonl before executor runs.
      let observedCleanAtExec = LockedFlag()
      let executor = SubmitCheckExecutor {
        let journalGone = !FileManager.default.fileExists(atPath: journalURL.path)
        let perfGone = !FileManager.default.fileExists(atPath: perfURL.path)
        observedCleanAtExec.set(journalGone && perfGone)
        return fixture.transcript
      }
      let server = ClosedEngineHelperServer(
        workingDirectory: fixture.destination,
        executor: executor,
        credentialValidator: ReconcilerAcceptingCredentials(),
        removalDisks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot()),
        removalAdminValidator: { _ in }
      )
      let handle = try openDirectory(fixture.stagedPackage)
      defer { try? handle.close() }

      let result = try await server.submit(
        packageDirectory: handle,
        authorization: try MachineOwnerAuthorization(
          username: "owner", password: Data("password".utf8)),
        operation: .install
      )
      XCTAssertEqual(result, fixture.transcript)
      XCTAssertTrue(
        observedCleanAtExec.value,
        "Stale journal and .performance.jsonl must be retired before executor runs"
      )
    }

    func testHelperSubmitDoesNotReconcileOnRetryRecoveryAuthorization() async throws {
      let fixture = try makeSubmitFixture()
      defer { try? FileManager.default.removeItem(at: fixture.root) }

      let journalURL = try writeJournal(
        fixture.uncommittedJournal,
        filename: "\(fixture.bindingHex).jsonl",
        in: fixture.destination
      )

      let observedJournalStillPresent = LockedFlag()
      let executor = SubmitCheckExecutor {
        let exists = FileManager.default.fileExists(atPath: journalURL.path)
        observedJournalStillPresent.set(exists)
        return fixture.transcript
      }
      let server = ClosedEngineHelperServer(
        workingDirectory: fixture.destination,
        executor: executor,
        credentialValidator: ReconcilerAcceptingCredentials(),
        removalDisks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot()),
        removalAdminValidator: { _ in }
      )
      let handle = try openDirectory(fixture.stagedPackage)
      defer { try? handle.close() }

      _ = try await server.submit(
        packageDirectory: handle,
        authorization: try MachineOwnerAuthorization(
          username: "owner", password: Data("password".utf8)),
        operation: .retryRecoveryAuthorization
      )
      XCTAssertTrue(
        observedJournalStillPresent.value,
        "retryRecoveryAuthorization must never retire execution journals"
      )
    }

    // MARK: - v2.4.2 Cross-Version Legacy Journal Discovery & Upgrade Continuity

    func testCrossVersionLegacyDiscoveryClassifiesAndHandlesAllSevenHistoricalJournalStates()
      throws
    {
      let v242BindingHex = String(repeating: "2", count: 64)
      let v250BindingDigest = "sha256:" + String(repeating: "5", count: 64)
      let currentPlan = makeValidResizeJournal()
      let evidenceDigest = Self.sha256(Data("{\"uuid\":\"stub-v242\"}".utf8))
      let v242EngineDigest = Self.sha256(Data("engine-v2.4.2".utf8))
      let v242MetadataDigest = Self.sha256(Data("metadata-v2.4.2".utf8))
      let v242PayloadDigest = Self.sha256(Data("payload-v2.4.2".utf8))
      let v242EngineVersion = "v0.9.2-omarchy.20261201.v242baseline"
      let v242ResizeLength: UInt64 = 100_000_000_000
      let v242ResizeOffset = Self.macOSOffset + Self.macOSSize - v242ResizeLength
      let historicalTimestamp = Date(timeIntervalSince1970: 1_750_000_000)

      func stamp(_ url: URL) throws {
        try FileManager.default.setAttributes(
          [.creationDate: historicalTimestamp, .modificationDate: historicalTimestamp],
          ofItemAtPath: url.path
        )
      }

      func assertTimestampPreserved(_ url: URL, file: StaticString = #filePath, line: UInt = #line)
        throws
      {
        let values = try url.resourceValues(
          forKeys: [.creationDateKey, .contentModificationDateKey]
        )
        XCTAssertEqual(
          values.creationDate?.timeIntervalSince1970 ?? 0,
          historicalTimestamp.timeIntervalSince1970,
          accuracy: 1.0,
          "Classification must preserve original creation timestamp",
          file: file,
          line: line
        )
        XCTAssertEqual(
          values.contentModificationDate?.timeIntervalSince1970 ?? 0,
          historicalTimestamp.timeIntervalSince1970,
          accuracy: 1.0,
          "Classification must preserve original modification timestamp",
          file: file,
          line: line
        )
      }

      // State 1: Empty (0-byte) historical v2.4.2 journal -> preserved untouched, .notApplicable.
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let journal = try writeJournal(Data(), filename: "\(v242BindingHex).jsonl", in: root)
        try stamp(journal)

        let scan = UncommittedAPFSJournalReconciler.discoverLegacyJournals(
          in: root,
          expectedDeviceIdentifier: Self.deviceIdentifier,
          expectedStoreIdentifier: Self.storeIdentifier,
          currentBindingDigest: v250BindingDigest
        )
        guard case .scanned(let entries) = scan, entries.count == 1 else {
          return XCTFail("Expected single scanned entry, got \(scan)")
        }
        XCTAssertEqual(entries[0].formatVersion, 1)
        XCTAssertEqual(entries[0].bindingHex, v242BindingHex)
        XCTAssertFalse(entries[0].isCurrentBinding)
        XCTAssertEqual(entries[0].classification, .empty)

        let outcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
          package: makePackage(
            in: root, planDigest: currentPlan.planDigest, bindingDigest: v250BindingDigest),
          workingDirectory: root,
          disks: ReconcilerTestDisks(snapshotValue: nil)
        )
        XCTAssertEqual(outcome, .notApplicable)
        XCTAssertTrue(FileManager.default.fileExists(atPath: journal.path))
        try assertTimestampPreserved(journal)
      }

      // State 2: Read-only 1–3 record historical v2.4.2 transcripts -> preserved untouched, .notApplicable.
      for count in [1, 2, 3] {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let built = makeValidJournal(
          candidateKind: "resize",
          sourceIdentifier: "disk0s2",
          candidateOffset: Self.macOSOffset,
          candidateLength: Self.macOSSize,
          planOffset: v242ResizeOffset,
          planLength: v242ResizeLength,
          engineDigest: v242EngineDigest,
          metadataDigest: v242MetadataDigest,
          payloadDigest: v242PayloadDigest,
          engineVersion: v242EngineVersion,
          trailingRecords: []
        )
        let prefixLines = built.data.split(separator: 0x0A).prefix(count)
        let prefixJoined =
          prefixLines.map { String(decoding: $0, as: UTF8.self) }.joined(separator: "\n") + "\n"
        let prefixData = Data(prefixJoined.utf8)
        let journal = try writeJournal(prefixData, filename: "\(v242BindingHex).jsonl", in: root)
        try stamp(journal)

        let scan = UncommittedAPFSJournalReconciler.discoverLegacyJournals(
          in: root,
          expectedDeviceIdentifier: Self.deviceIdentifier,
          expectedStoreIdentifier: Self.storeIdentifier,
          currentBindingDigest: v250BindingDigest
        )
        guard case .scanned(let entries) = scan, entries.count == 1 else {
          return XCTFail("Expected single scanned entry for \(count)-line transcript")
        }
        XCTAssertEqual(entries[0].classification, .readOnlyPrefix(recordCount: count))

        let outcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
          package: makePackage(
            in: root, planDigest: currentPlan.planDigest, bindingDigest: v250BindingDigest),
          workingDirectory: root,
          disks: ReconcilerTestDisks(snapshotValue: nil)
        )
        XCTAssertEqual(outcome, .notApplicable)
        XCTAssertTrue(FileManager.default.fileExists(atPath: journal.path))
        try assertTimestampPreserved(journal)
      }

      // State 3: 4-record uncommitted apfs_preparation_started historical v2.4.2 journal
      // with different bindingDigest/engine/size on untouched disk -> retired cleanly while
      // coexisting 3-record no-mutation journal is preserved untouched.
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let readOnlyHex = String(repeating: "1", count: 64)
        let v242Uncommitted = makeValidJournal(
          candidateKind: "resize",
          sourceIdentifier: "disk0s2",
          candidateOffset: Self.macOSOffset,
          candidateLength: Self.macOSSize,
          planOffset: v242ResizeOffset,
          planLength: v242ResizeLength,
          engineDigest: v242EngineDigest,
          metadataDigest: v242MetadataDigest,
          payloadDigest: v242PayloadDigest,
          engineVersion: v242EngineVersion
        )
        XCTAssertNotEqual(v242Uncommitted.planDigest, currentPlan.planDigest)
        let readOnly = makeValidJournal(
          candidateKind: "resize",
          sourceIdentifier: "disk0s2",
          candidateOffset: Self.macOSOffset,
          candidateLength: Self.macOSSize,
          planOffset: v242ResizeOffset,
          planLength: v242ResizeLength,
          engineDigest: v242EngineDigest,
          metadataDigest: v242MetadataDigest,
          payloadDigest: v242PayloadDigest,
          engineVersion: v242EngineVersion,
          trailingRecords: []
        )
        let uncommittedURL = try writeJournal(
          v242Uncommitted.data, filename: "\(v242BindingHex).jsonl", in: root)
        let perfURL = URL(
          fileURLWithPath: uncommittedURL.path
            + UncommittedAPFSJournalReconciler.performanceCompanionSuffix)
        try Data("{\"stage\":\"prepare_target\"}\n".utf8).write(to: perfURL)
        try FileManager.default.setAttributes(
          [.posixPermissions: 0o600],
          ofItemAtPath: perfURL.path
        )
        let readOnlyURL = try writeJournal(
          readOnly.data, filename: "\(readOnlyHex).jsonl", in: root)
        try stamp(readOnlyURL)

        let outcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
          package: makePackage(
            in: root, planDigest: currentPlan.planDigest, bindingDigest: v250BindingDigest),
          workingDirectory: root,
          disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
        )
        XCTAssertEqual(outcome, .reconciled)
        XCTAssertFalse(FileManager.default.fileExists(atPath: uncommittedURL.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: perfURL.path))
        XCTAssertTrue(
          FileManager.default.fileExists(atPath: readOnlyURL.path),
          "Coexisting 3-record no-mutation transcript must remain preserved"
        )
        try assertTimestampPreserved(readOnlyURL)

        let retiredDir = root.appendingPathComponent(
          "retired-execution-journals",
          isDirectory: true
        )
        let archivedDirs = try FileManager.default.contentsOfDirectory(
          at: retiredDir, includingPropertiesForKeys: nil)
        XCTAssertEqual(archivedDirs.count, 1)
        XCTAssertTrue(
          FileManager.default.fileExists(
            atPath: archivedDirs[0].appendingPathComponent("\(v242BindingHex).jsonl").path)
        )
        XCTAssertTrue(
          FileManager.default.fileExists(
            atPath: archivedDirs[0]
              .appendingPathComponent("\(v242BindingHex).jsonl.performance.jsonl").path)
        )
      }

      // State 4: 4-record uncommitted apfs_preparation_started historical v2.4.2 journal
      // where live safety/disk check fails (trapped space, active resize, orphaned evidence, or
      // store mismatch) -> fails closed with ambiguousHistoricalJournal retaining evidence.
      do {
        let v242Uncommitted = makeValidJournal(
          candidateKind: "resize",
          sourceIdentifier: "disk0s2",
          candidateOffset: Self.macOSOffset,
          candidateLength: Self.macOSSize,
          planOffset: v242ResizeOffset,
          planLength: v242ResizeLength,
          engineDigest: v242EngineDigest,
          metadataDigest: v242MetadataDigest,
          payloadDigest: v242PayloadDigest,
          engineVersion: v242EngineVersion
        )

        // 4a. Trapped APFS space fails closed.
        var trapped = makeUntouchedResizeSnapshot()
        trapped.macOSContainerCeiling = Self.macOSSize - (2 << 30)
        do {
          let root = try makeWorkingDirectory()
          defer { try? FileManager.default.removeItem(at: root) }
          let journal = try writeJournal(
            v242Uncommitted.data, filename: "\(v242BindingHex).jsonl", in: root)
          try stamp(journal)
          XCTAssertThrowsError(
            try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
              package: makePackage(
                in: root, planDigest: currentPlan.planDigest, bindingDigest: v250BindingDigest),
              workingDirectory: root,
              disks: ReconcilerTestDisks(snapshotValue: trapped)
            )
          ) { error in
            XCTAssertEqual(
              error as? UncommittedAPFSJournalReconciler.RetirementError,
              .ambiguousHistoricalJournal
            )
          }
          XCTAssertTrue(FileManager.default.fileExists(atPath: journal.path))
          try assertTimestampPreserved(journal)
        }

        // 4b. Active APFS preparation process fails closed.
        do {
          let root = try makeWorkingDirectory()
          defer { try? FileManager.default.removeItem(at: root) }
          let journal = try writeJournal(
            v242Uncommitted.data, filename: "\(v242BindingHex).jsonl", in: root)
          try stamp(journal)
          XCTAssertThrowsError(
            try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
              package: makePackage(
                in: root, planDigest: currentPlan.planDigest, bindingDigest: v250BindingDigest),
              workingDirectory: root,
              disks: ReconcilerTestDisks(
                activeResizeSequence: [true],
                snapshotValue: makeUntouchedResizeSnapshot()
              )
            )
          ) { error in
            XCTAssertEqual(
              error as? UncommittedAPFSJournalReconciler.RetirementError,
              .ambiguousHistoricalJournal
            )
          }
          XCTAssertTrue(FileManager.default.fileExists(atPath: journal.path))
          try assertTimestampPreserved(journal)
        }

        // 4c. Orphaned `.apfs-target-prepared.evidence` beside historical 4-line journal fails closed.
        do {
          let root = try makeWorkingDirectory()
          defer { try? FileManager.default.removeItem(at: root) }
          let journal = try writeJournal(
            v242Uncommitted.data, filename: "\(v242BindingHex).jsonl", in: root)
          let evidence = URL(fileURLWithPath: journal.path + ".apfs-target-prepared.evidence")
          try Data("{\"uuid\":\"stub\"}".utf8).write(to: evidence)
          try stamp(journal)
          XCTAssertThrowsError(
            try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
              package: makePackage(
                in: root, planDigest: currentPlan.planDigest, bindingDigest: v250BindingDigest),
              workingDirectory: root,
              disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
            )
          ) { error in
            XCTAssertEqual(
              error as? UncommittedAPFSJournalReconciler.RetirementError,
              .ambiguousHistoricalJournal
            )
          }
          XCTAssertTrue(FileManager.default.fileExists(atPath: journal.path))
          XCTAssertTrue(FileManager.default.fileExists(atPath: evidence.path))
          try assertTimestampPreserved(journal)
        }
      }

      // State 5: Completed APFS checkpoint (`apfs-target-prepared`) historical v2.4.2 journal ->
      // fails closed with mutatingHistoricalJournal, retaining journal and evidence.
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let built = makeValidJournal(
          candidateKind: "resize",
          sourceIdentifier: "disk0s2",
          candidateOffset: Self.macOSOffset,
          candidateLength: Self.macOSSize,
          planOffset: v242ResizeOffset,
          planLength: v242ResizeLength,
          engineDigest: v242EngineDigest,
          metadataDigest: v242MetadataDigest,
          payloadDigest: v242PayloadDigest,
          engineVersion: v242EngineVersion,
          trailingRecords: [
            ("event", ["name": "apfs_preparation_started"]),
            (
              "checkpoint",
              [
                "identifier": "apfs-target-prepared",
                "phase": "apfs_preparation",
                "evidence_digest": evidenceDigest,
              ]
            ),
          ]
        )
        let journal = try writeJournal(built.data, filename: "\(v242BindingHex).jsonl", in: root)
        let evidence = URL(fileURLWithPath: journal.path + ".apfs-target-prepared.evidence")
        try Data("{\"uuid\":\"stub-v242\"}".utf8).write(to: evidence)
        try stamp(journal)

        let scan = UncommittedAPFSJournalReconciler.discoverLegacyJournals(
          in: root,
          expectedDeviceIdentifier: Self.deviceIdentifier,
          expectedStoreIdentifier: Self.storeIdentifier,
          currentBindingDigest: v250BindingDigest
        )
        guard case .scanned(let entries) = scan, entries.count == 1 else {
          return XCTFail("Expected single scanned entry")
        }
        XCTAssertEqual(entries[0].classification, .completedAPFSCheckpoint)

        XCTAssertThrowsError(
          try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
            package: makePackage(
              in: root, planDigest: currentPlan.planDigest, bindingDigest: v250BindingDigest),
            workingDirectory: root,
            disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
          )
        ) { error in
          XCTAssertEqual(
            error as? UncommittedAPFSJournalReconciler.RetirementError,
            .mutatingHistoricalJournal
          )
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: journal.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: evidence.path))
        try assertTimestampPreserved(journal)
      }

      // State 6: Interrupted stub/ESP and completed historical v2.4.2 journals ->
      // fail closed with mutatingHistoricalJournal, retaining all evidence.
      let mutatingTrails: [[(type: String, payload: [String: Any])]] = [
        [
          ("event", ["name": "apfs_preparation_started"]),
          (
            "checkpoint",
            [
              "identifier": "apfs-target-prepared",
              "phase": "apfs_preparation",
              "evidence_digest": evidenceDigest,
            ]
          ),
          ("event", ["name": "stub_and_esp_started"]),
        ],
        [
          ("event", ["name": "apfs_preparation_started"]),
          (
            "checkpoint",
            [
              "identifier": "apfs-target-prepared",
              "phase": "apfs_preparation",
              "evidence_digest": evidenceDigest,
            ]
          ),
          ("event", ["name": "stub_and_esp_started"]),
          (
            "checkpoint",
            [
              "identifier": "stub-and-esp-installed",
              "phase": "stub_and_esp",
              "evidence_digest": evidenceDigest,
            ]
          ),
          ("event", ["name": "recovery_handoff_started"]),
          (
            "checkpoint",
            [
              "identifier": "recovery-handoff-prepared",
              "phase": "awaiting_recovery",
              "evidence_digest": evidenceDigest,
            ]
          ),
          ("completion", ["outcome": "awaiting_recovery"]),
        ],
      ]
      for trail in mutatingTrails {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let built = makeValidJournal(
          candidateKind: "resize",
          sourceIdentifier: "disk0s2",
          candidateOffset: Self.macOSOffset,
          candidateLength: Self.macOSSize,
          planOffset: v242ResizeOffset,
          planLength: v242ResizeLength,
          engineDigest: v242EngineDigest,
          metadataDigest: v242MetadataDigest,
          payloadDigest: v242PayloadDigest,
          engineVersion: v242EngineVersion,
          trailingRecords: trail
        )
        let journal = try writeJournal(built.data, filename: "\(v242BindingHex).jsonl", in: root)
        let receipt = URL(fileURLWithPath: journal.path + ".partitions.receipt")
        try Data("{\"efi\":\"uuid\"}".utf8).write(to: receipt)
        try stamp(journal)

        let scan = UncommittedAPFSJournalReconciler.discoverLegacyJournals(
          in: root,
          expectedDeviceIdentifier: Self.deviceIdentifier,
          expectedStoreIdentifier: Self.storeIdentifier,
          currentBindingDigest: v250BindingDigest
        )
        guard case .scanned(let entries) = scan, entries.count == 1 else {
          return XCTFail("Expected single scanned entry")
        }
        XCTAssertEqual(entries[0].classification, .interruptedOrCompletedMutation)

        XCTAssertThrowsError(
          try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
            package: makePackage(
              in: root, planDigest: currentPlan.planDigest, bindingDigest: v250BindingDigest),
            workingDirectory: root,
            disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
          )
        ) { error in
          XCTAssertEqual(
            error as? UncommittedAPFSJournalReconciler.RetirementError,
            .mutatingHistoricalJournal
          )
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: journal.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: receipt.path))
        try assertTimestampPreserved(journal)
      }

      // State 7: Corrupted/truncated historical v2.4.2 journal ->
      // fails closed with unsafeOrUnverifiableJournal, even when a reconcilable
      // historical journal sits alongside it (nothing is partially retired).
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let goodHex = String(repeating: "3", count: 64)
        let goodBuilt = makeValidJournal(
          candidateKind: "resize",
          sourceIdentifier: "disk0s2",
          candidateOffset: Self.macOSOffset,
          candidateLength: Self.macOSSize,
          planOffset: v242ResizeOffset,
          planLength: v242ResizeLength,
          engineDigest: v242EngineDigest,
          metadataDigest: v242MetadataDigest,
          payloadDigest: v242PayloadDigest,
          engineVersion: v242EngineVersion
        )
        let goodURL = try writeJournal(goodBuilt.data, filename: "\(goodHex).jsonl", in: root)
        let corruptURL = try writeJournal(
          Data("{\"schema_version\":1,\"sequence\":1,\"truncated".utf8),
          filename: "\(v242BindingHex).jsonl",
          in: root
        )
        try stamp(goodURL)
        try stamp(corruptURL)

        let scan = UncommittedAPFSJournalReconciler.discoverLegacyJournals(
          in: root,
          expectedDeviceIdentifier: Self.deviceIdentifier,
          expectedStoreIdentifier: Self.storeIdentifier,
          currentBindingDigest: v250BindingDigest
        )
        guard case .scanned(let entries) = scan, entries.count == 2 else {
          return XCTFail("Expected two scanned entries")
        }
        XCTAssertEqual(
          entries.first(where: { $0.bindingHex == v242BindingHex })?.classification,
          .corruptOrUnsafe
        )

        XCTAssertThrowsError(
          try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
            package: makePackage(
              in: root, planDigest: currentPlan.planDigest, bindingDigest: v250BindingDigest),
            workingDirectory: root,
            disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
          )
        ) { error in
          XCTAssertEqual(
            error as? UncommittedAPFSJournalReconciler.RetirementError,
            .unsafeOrUnverifiableJournal
          )
        }
        XCTAssertTrue(
          FileManager.default.fileExists(atPath: goodURL.path),
          "Reconcilable journal must not be retired when a sibling historical journal fails closed"
        )
        XCTAssertTrue(FileManager.default.fileExists(atPath: corruptURL.path))
        try assertTimestampPreserved(goodURL)
        try assertTimestampPreserved(corruptURL)
      }
    }

    func testV242UpgradeSettlesLegacyRemovalRecordByTimestampBeforeCrossVersionReconciliation()
      async throws
    {
      let fixture = try makeSubmitFixture()
      defer { try? FileManager.default.removeItem(at: fixture.root) }

      let removalID = UUID()
      let removalRecord = fixture.destination.appendingPathComponent(
        "removal-\(removalID.uuidString).json")
      let legacyRemovalPayload = #"{"plan":{"members":[],"targetMacOSBytes":1},"phase":"complete"}"#
      let removalDate = Date(timeIntervalSinceNow: -1800)

      // 1. Pre-removal v2.4.2 completed install journal (created BEFORE removal record).
      let preRemovalHex = String(repeating: "a", count: 64)
      let evidenceDigest = Self.sha256(Data("{\"uuid\":\"old-stub\"}".utf8))
      let preRemovalBuilt = makeValidJournal(
        candidateKind: "resize",
        sourceIdentifier: "disk0s2",
        candidateOffset: Self.macOSOffset,
        candidateLength: Self.macOSSize,
        planOffset: Self.resizeOffset,
        planLength: Self.resizeLength,
        engineDigest: Self.sha256(Data("engine-v2.4.1".utf8)),
        metadataDigest: Self.sha256(Data("metadata-v2.4.1".utf8)),
        payloadDigest: Self.sha256(Data("payload-v2.4.1".utf8)),
        engineVersion: "v0.9.2-omarchy.20261115.v241",
        trailingRecords: [
          ("event", ["name": "apfs_preparation_started"]),
          (
            "checkpoint",
            [
              "identifier": "apfs-target-prepared",
              "phase": "apfs_preparation",
              "evidence_digest": evidenceDigest,
            ]
          ),
          ("event", ["name": "stub_and_esp_started"]),
          (
            "checkpoint",
            [
              "identifier": "stub-and-esp-installed",
              "phase": "stub_and_esp",
              "evidence_digest": evidenceDigest,
            ]
          ),
          ("event", ["name": "recovery_handoff_started"]),
          (
            "checkpoint",
            [
              "identifier": "recovery-handoff-prepared",
              "phase": "awaiting_recovery",
              "evidence_digest": evidenceDigest,
            ]
          ),
          ("completion", ["outcome": "awaiting_recovery"]),
        ]
      )
      let preRemovalURL = try writeJournal(
        preRemovalBuilt.data,
        filename: "\(preRemovalHex).jsonl",
        in: fixture.destination
      )
      try FileManager.default.setAttributes(
        [.creationDate: removalDate.addingTimeInterval(-300)],
        ofItemAtPath: preRemovalURL.path
      )

      // Write the legacy removal record (without `executionJournalsRetired`) stamped at removalDate.
      try Data(legacyRemovalPayload.utf8).write(to: removalRecord)
      try FileManager.default.setAttributes(
        [.modificationDate: removalDate],
        ofItemAtPath: removalRecord.path
      )

      // 2. Post-removal v2.4.2 uncommitted 4-line journal (created AFTER removal record,
      //    with a different bindingDigest & different resize length on an untouched disk).
      let postRemovalHex = String(repeating: "c", count: 64)
      let v242Length: UInt64 = 90_000_000_000
      let postRemovalBuilt = makeValidJournal(
        candidateKind: "resize",
        sourceIdentifier: "disk0s2",
        candidateOffset: Self.macOSOffset,
        candidateLength: Self.macOSSize,
        planOffset: Self.macOSOffset + Self.macOSSize - v242Length,
        planLength: v242Length,
        engineDigest: Self.sha256(Data("engine-v2.4.2".utf8)),
        metadataDigest: Self.sha256(Data("metadata-v2.4.2".utf8)),
        payloadDigest: Self.sha256(Data("payload-v2.4.2".utf8)),
        engineVersion: "v0.9.2-omarchy.20261201.v242"
      )
      let postRemovalURL = try writeJournal(
        postRemovalBuilt.data,
        filename: "\(postRemovalHex).jsonl",
        in: fixture.destination
      )

      // 3. Submit new v2.5.0 package (different bindingDigest).
      //    Expected sequence:
      //    (a) settleEarlierRemovals retires ONLY preRemovalURL into retired/<removalID>/
      //        and durably sets executionJournalsRetired = true.
      //    (b) UncommittedAPFSJournalReconciler discovers postRemovalURL across bindings,
      //        verifies untouched disk, and retires it into retired/reconciled-<UUID>/.
      //    (c) Executor runs cleanly!
      let observedCleanAtExec = LockedFlag()
      let server = ClosedEngineHelperServer(
        workingDirectory: fixture.destination,
        executor: SubmitCheckExecutor {
          let preGone = !FileManager.default.fileExists(atPath: preRemovalURL.path)
          let postGone = !FileManager.default.fileExists(atPath: postRemovalURL.path)
          observedCleanAtExec.set(preGone && postGone)
          return fixture.transcript
        },
        credentialValidator: ReconcilerAcceptingCredentials(),
        removalDisks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot()),
        removalAdminValidator: { _ in }
      )
      let handle = try openDirectory(fixture.stagedPackage)
      defer { try? handle.close() }

      let result = try await server.submit(
        packageDirectory: handle,
        authorization: try MachineOwnerAuthorization(
          username: "owner", password: Data("password".utf8)),
        operation: .install
      )
      XCTAssertEqual(result, fixture.transcript)
      XCTAssertTrue(observedCleanAtExec.value)

      // Verify removal record was durably marked executionJournalsRetired = true.
      let settledJSON = try XCTUnwrap(
        JSONSerialization.jsonObject(with: Data(contentsOf: removalRecord)) as? [String: Any]
      )
      XCTAssertEqual(settledJSON["executionJournalsRetired"] as? Bool, true)

      // Verify pre-removal journal landed under the removal ticket directory and
      // post-removal uncommitted journal landed under reconciled-<UUID>.
      let retiredDir = fixture.destination.appendingPathComponent(
        "retired-execution-journals", isDirectory: true)
      XCTAssertTrue(
        FileManager.default.fileExists(
          atPath: retiredDir.appendingPathComponent(
            "\(removalID.uuidString)/\(preRemovalHex).jsonl"
          ).path
        )
      )
      let retiredFolders = try FileManager.default.contentsOfDirectory(
        at: retiredDir, includingPropertiesForKeys: nil)
      let reconciledFolder = try XCTUnwrap(
        retiredFolders.first { $0.lastPathComponent.hasPrefix("reconciled-") }
      )
      XCTAssertTrue(
        FileManager.default.fileExists(
          atPath: reconciledFolder.appendingPathComponent("\(postRemovalHex).jsonl").path)
      )
    }

    func testExecutionJournalsRetiredFalseAndTrueStatesPreserveAtomicSettlementOrdering()
      async throws
    {
      let evidenceDigest = Self.sha256(Data("{\"uuid\":\"stub-settled\"}".utf8))

      // Case 1: executionJournalsRetired == false retires ALL pre-existing journals first,
      // durably writes executionJournalsRetired = true, and allows the new install to proceed.
      do {
        let fixture = try makeSubmitFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        let v242Hex = String(repeating: "d", count: 64)
        let oldMutating = makeValidJournal(
          candidateKind: "resize",
          sourceIdentifier: "disk0s2",
          candidateOffset: Self.macOSOffset,
          candidateLength: Self.macOSSize,
          planOffset: Self.resizeOffset,
          planLength: Self.resizeLength,
          engineDigest: Self.sha256(Data("engine-old".utf8)),
          metadataDigest: Self.sha256(Data("metadata-old".utf8)),
          payloadDigest: Self.sha256(Data("payload-old".utf8)),
          engineVersion: "v0.9.2-omarchy.20261201.v242",
          trailingRecords: [
            ("event", ["name": "apfs_preparation_started"]),
            (
              "checkpoint",
              [
                "identifier": "apfs-target-prepared",
                "phase": "apfs_preparation",
                "evidence_digest": evidenceDigest,
              ]
            ),
          ]
        )
        let oldJournalURL = try writeJournal(
          oldMutating.data, filename: "\(v242Hex).jsonl", in: fixture.destination)
        let removalID = UUID()
        let removalRecord = fixture.destination.appendingPathComponent(
          "removal-\(removalID.uuidString).json")
        let unretired =
          #"{"executionJournalsRetired":false,"phase":"complete","plan":{"members":[],"targetMacOSBytes":1}}"#
        try Data(unretired.utf8).write(to: removalRecord)

        let server = ClosedEngineHelperServer(
          workingDirectory: fixture.destination,
          executor: SubmitCheckExecutor { fixture.transcript },
          credentialValidator: ReconcilerAcceptingCredentials(),
          removalDisks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot()),
          removalAdminValidator: { _ in }
        )
        let handle = try openDirectory(fixture.stagedPackage)
        defer { try? handle.close() }

        let result = try await server.submit(
          packageDirectory: handle,
          authorization: try MachineOwnerAuthorization(
            username: "owner", password: Data("password".utf8)),
          operation: .install
        )
        XCTAssertEqual(result, fixture.transcript)
        XCTAssertFalse(FileManager.default.fileExists(atPath: oldJournalURL.path))
        let settledJSON = try XCTUnwrap(
          JSONSerialization.jsonObject(with: Data(contentsOf: removalRecord)) as? [String: Any]
        )
        XCTAssertEqual(settledJSON["executionJournalsRetired"] as? Bool, true)
      }

      // Case 2: executionJournalsRetired == true does NOT sweep execution-journals/, so a
      // subsequent mutating historical v2.4.2 journal fails closed retaining all evidence.
      do {
        let fixture = try makeSubmitFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        let v242Hex = String(repeating: "f", count: 64)
        let postRemovalMutating = makeValidJournal(
          candidateKind: "resize",
          sourceIdentifier: "disk0s2",
          candidateOffset: Self.macOSOffset,
          candidateLength: Self.macOSSize,
          planOffset: Self.resizeOffset,
          planLength: Self.resizeLength,
          engineDigest: Self.sha256(Data("engine-v242".utf8)),
          metadataDigest: Self.sha256(Data("metadata-v242".utf8)),
          payloadDigest: Self.sha256(Data("payload-v242".utf8)),
          engineVersion: "v0.9.2-omarchy.20261201.v242",
          trailingRecords: [
            ("event", ["name": "apfs_preparation_started"]),
            (
              "checkpoint",
              [
                "identifier": "apfs-target-prepared",
                "phase": "apfs_preparation",
                "evidence_digest": evidenceDigest,
              ]
            ),
          ]
        )
        let journalURL = try writeJournal(
          postRemovalMutating.data, filename: "\(v242Hex).jsonl", in: fixture.destination)
        let removalID = UUID()
        let removalRecord = fixture.destination.appendingPathComponent(
          "removal-\(removalID.uuidString).json")
        let settled =
          #"{"executionJournalsRetired":true,"phase":"complete","plan":{"members":[],"targetMacOSBytes":1}}"#
        try Data(settled.utf8).write(to: removalRecord)

        let executorCalled = LockedFlag()
        let server = ClosedEngineHelperServer(
          workingDirectory: fixture.destination,
          executor: SubmitCheckExecutor {
            executorCalled.set(true)
            return fixture.transcript
          },
          credentialValidator: ReconcilerAcceptingCredentials(),
          removalDisks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot()),
          removalAdminValidator: { _ in }
        )
        let handle = try openDirectory(fixture.stagedPackage)
        defer { try? handle.close() }

        do {
          _ = try await server.submit(
            packageDirectory: handle,
            authorization: try MachineOwnerAuthorization(
              username: "owner", password: Data("password".utf8)),
            operation: .install
          )
          XCTFail("Expected post-settlement mutating historical journal to fail closed")
        } catch {
          XCTAssertEqual(error as? ClosedEngineHelperError, .earlierInstallRecordUncleared)
        }
        XCTAssertFalse(executorCalled.value)
        XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))
      }
    }

    func testHelperSubmitFailsClosedOnMutatingHistoricalV242JournalAndPreservesRecoveryMarkers()
      async throws
    {
      let fixture = try makeSubmitFixture()
      defer { try? FileManager.default.removeItem(at: fixture.root) }

      let v242Hex = String(repeating: "e", count: 64)
      let evidenceDigest = Self.sha256(Data("{\"uuid\":\"stub-in-progress\"}".utf8))
      let interruptedStub = makeValidJournal(
        candidateKind: "resize",
        sourceIdentifier: "disk0s2",
        candidateOffset: Self.macOSOffset,
        candidateLength: Self.macOSSize,
        planOffset: Self.resizeOffset,
        planLength: Self.resizeLength,
        engineDigest: Self.sha256(Data("engine-v2.4.2".utf8)),
        metadataDigest: Self.sha256(Data("metadata-v2.4.2".utf8)),
        payloadDigest: Self.sha256(Data("payload-v2.4.2".utf8)),
        engineVersion: "v0.9.2-omarchy.20261201.v242",
        trailingRecords: [
          ("event", ["name": "apfs_preparation_started"]),
          (
            "checkpoint",
            [
              "identifier": "apfs-target-prepared",
              "phase": "apfs_preparation",
              "evidence_digest": evidenceDigest,
            ]
          ),
          ("event", ["name": "stub_and_esp_started"]),
        ]
      )
      let journalURL = try writeJournal(
        interruptedStub.data, filename: "\(v242Hex).jsonl", in: fixture.destination)
      let evidenceURL = URL(fileURLWithPath: journalURL.path + ".apfs-target-prepared.evidence")
      try Data("{\"uuid\":\"stub-in-progress\"}".utf8).write(to: evidenceURL)

      let priorBootUUID = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"
      try InstallBootSessionMarker.write(uuid: priorBootUUID, in: fixture.destination)
      let observation = TrappedSpaceObservation(
        bootSessionUUID: priorBootUUID,
        storeUUID: Self.macOSStoreUUID,
        containerUUID: Self.macOSContainerUUID,
        partitionOffset: Self.macOSOffset,
        partitionBytes: Self.macOSSize,
        containerCeilingBytes: Self.macOSSize - (2 << 30),
        observedAtUnixSeconds: Date().timeIntervalSince1970 - 600
      )
      try InstallBootSessionMarker.writeTrappedObservation(observation, in: fixture.destination)

      let executorCalled = LockedFlag()
      let server = ClosedEngineHelperServer(
        workingDirectory: fixture.destination,
        executor: SubmitCheckExecutor {
          executorCalled.set(true)
          return fixture.transcript
        },
        credentialValidator: ReconcilerAcceptingCredentials(),
        removalDisks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot()),
        removalAdminValidator: { _ in },
        currentBootSessionUUID: { "FFFFFFFF-1111-2222-3333-444444444444" }
      )
      let handle = try openDirectory(fixture.stagedPackage)
      defer { try? handle.close() }

      do {
        _ = try await server.submit(
          packageDirectory: handle,
          authorization: try MachineOwnerAuthorization(
            username: "owner", password: Data("password".utf8)),
          operation: .install
        )
        XCTFail("Mutating historical v2.4.2 journal must fail closed at the helper boundary")
      } catch {
        XCTAssertEqual(error as? ClosedEngineHelperError, .earlierInstallRecordUncleared)
      }
      XCTAssertFalse(executorCalled.value)
      XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))
      XCTAssertTrue(FileManager.default.fileExists(atPath: evidenceURL.path))
      XCTAssertEqual(
        InstallBootSessionMarker.read(in: fixture.destination),
        .present(priorBootUUID)
      )
      if case .present(let kept, _) = InstallBootSessionMarker.readTrappedObservation(
        in: fixture.destination)
      {
        XCTAssertEqual(kept, observation)
      } else {
        XCTFail("Trapped-space observation must be retained when historical journal fails closed")
      }
    }

    func testReconcilerFailsClosedOnConcurrentJournalAdditionMutationAndSameSizeOverwrite() throws {
      let v250BindingDigest = "sha256:" + String(repeating: "5", count: 64)
      let currentPlan = makeValidResizeJournal()
      let histHex = String(repeating: "2", count: 64)
      let siblingHex = String(repeating: "3", count: 64)
      let addedHex = String(repeating: "4", count: 64)

      let reconcilable = makeValidJournal(
        candidateKind: "resize",
        sourceIdentifier: "disk0s2",
        candidateOffset: Self.macOSOffset,
        candidateLength: Self.macOSSize,
        planOffset: Self.resizeOffset,
        planLength: Self.resizeLength,
        engineDigest: Self.sha256(Data("engine-v242".utf8)),
        metadataDigest: Self.sha256(Data("metadata-v242".utf8)),
        payloadDigest: Self.sha256(Data("payload-v242".utf8)),
        engineVersion: "v0.9.2-omarchy.20261201.v242"
      )
      let readOnlySibling = makeValidJournal(
        candidateKind: "resize",
        sourceIdentifier: "disk0s2",
        candidateOffset: Self.macOSOffset,
        candidateLength: Self.macOSSize,
        planOffset: Self.resizeOffset,
        planLength: Self.resizeLength,
        engineDigest: Self.sha256(Data("engine-v242".utf8)),
        metadataDigest: Self.sha256(Data("metadata-v242".utf8)),
        payloadDigest: Self.sha256(Data("payload-v242".utf8)),
        engineVersion: "v0.9.2-omarchy.20261201.v242",
        trailingRecords: []
      )

      // 1. Concurrent addition of a new sibling journal before retirement fails closed.
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let histURL = try writeJournal(reconcilable.data, filename: "\(histHex).jsonl", in: root)

        XCTAssertThrowsError(
          try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
            package: makePackage(
              in: root, planDigest: currentPlan.planDigest, bindingDigest: v250BindingDigest),
            workingDirectory: root,
            disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot()),
            beforeRetirement: {
              _ = try self.writeJournal(
                reconcilable.data, filename: "\(addedHex).jsonl", in: root)
            }
          )
        ) { error in
          XCTAssertEqual(
            error as? UncommittedAPFSJournalReconciler.RetirementError,
            .journalChangedBeforeRename
          )
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: histURL.path))
      }

      // 2. Concurrent mutation of a preserved 3-record sibling to 4 records fails closed.
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let histURL = try writeJournal(reconcilable.data, filename: "\(histHex).jsonl", in: root)
        let siblingURL = try writeJournal(
          readOnlySibling.data, filename: "\(siblingHex).jsonl", in: root)

        XCTAssertThrowsError(
          try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
            package: makePackage(
              in: root, planDigest: currentPlan.planDigest, bindingDigest: v250BindingDigest),
            workingDirectory: root,
            disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot()),
            beforeRetirement: {
              try reconcilable.data.write(to: siblingURL)
              try FileManager.default.setAttributes(
                [.posixPermissions: 0o600], ofItemAtPath: siblingURL.path)
            }
          )
        ) { error in
          XCTAssertEqual(
            error as? UncommittedAPFSJournalReconciler.RetirementError,
            .journalChangedBeforeRename
          )
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: histURL.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: siblingURL.path))
      }

      // 3. In-place same-inode same-size overwrite of the reconcilable journal fails closed.
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let histURL = try writeJournal(reconcilable.data, filename: "\(histHex).jsonl", in: root)
        var mutated = reconcilable.data
        // Flip one ASCII byte inside the JSON payload while keeping exact byte count.
        mutated[mutated.count - 3] = mutated[mutated.count - 3] == 0x64 ? 0x65 : 0x64
        XCTAssertEqual(mutated.count, reconcilable.data.count)

        XCTAssertThrowsError(
          try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
            package: makePackage(
              in: root, planDigest: currentPlan.planDigest, bindingDigest: v250BindingDigest),
            workingDirectory: root,
            disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot()),
            beforeRetirement: {
              let fh = try FileHandle(forWritingTo: histURL)
              try fh.seek(toOffset: 0)
              try fh.write(contentsOf: mutated)
              try fh.close()
            }
          )
        ) { error in
          XCTAssertEqual(
            error as? UncommittedAPFSJournalReconciler.RetirementError,
            .journalChangedBeforeRename
          )
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: histURL.path))
      }
    }

    func testMultiJournalRetirementPersistsPendingMarkerAndCompletesDurablyOnRetry() throws {
      let v250BindingDigest = "sha256:" + String(repeating: "5", count: 64)
      let currentPlan = makeValidResizeJournal()
      let hist1Hex = String(repeating: "1", count: 64)
      let hist2Hex = String(repeating: "2", count: 64)

      let built1 = makeValidJournal(
        candidateKind: "resize",
        sourceIdentifier: "disk0s2",
        candidateOffset: Self.macOSOffset,
        candidateLength: Self.macOSSize,
        planOffset: Self.resizeOffset,
        planLength: Self.resizeLength,
        engineDigest: Self.sha256(Data("engine-1".utf8)),
        metadataDigest: Self.sha256(Data("metadata-1".utf8)),
        payloadDigest: Self.sha256(Data("payload-1".utf8)),
        engineVersion: "v0.9.2-omarchy.20261201.v1"
      )
      let built2 = makeValidJournal(
        candidateKind: "resize",
        sourceIdentifier: "disk0s2",
        candidateOffset: Self.macOSOffset,
        candidateLength: Self.macOSSize,
        planOffset: Self.resizeOffset,
        planLength: Self.resizeLength,
        engineDigest: Self.sha256(Data("engine-2".utf8)),
        metadataDigest: Self.sha256(Data("metadata-2".utf8)),
        payloadDigest: Self.sha256(Data("payload-2".utf8)),
        engineVersion: "v0.9.2-omarchy.20261201.v2"
      )

      // 1. Failing fsync on retired-execution-journals leaves pending marker; retry finalizes
      //    durably, clears the pending marker, and returns .reconciled.
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let url1 = try writeJournal(built1.data, filename: "\(hist1Hex).jsonl", in: root)
        let url2 = try writeJournal(built2.data, filename: "\(hist2Hex).jsonl", in: root)
        let pendingMarker = root.appendingPathComponent(
          UncommittedAPFSJournalReconciler.pendingRetirementFileName)

        XCTAssertThrowsError(
          try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
            package: makePackage(
              in: root, planDigest: currentPlan.planDigest, bindingDigest: v250BindingDigest),
            workingDirectory: root,
            disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot()),
            synchronize: { fd, label in
              if label == "retired-execution-journals" {
                throw UncommittedAPFSJournalReconciler.RetirementError.syncFailed(EIO)
              }
              guard fsync(fd) == 0 else {
                throw UncommittedAPFSJournalReconciler.RetirementError.syncFailed(errno)
              }
            }
          )
        ) { error in
          XCTAssertEqual(
            error as? UncommittedAPFSJournalReconciler.RetirementError,
            .syncFailed(EIO)
          )
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: pendingMarker.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: url1.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: url2.path))

        var syncedLabels = [String]()
        let retryOutcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
          package: makePackage(
            in: root, planDigest: currentPlan.planDigest, bindingDigest: v250BindingDigest),
          workingDirectory: root,
          disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot()),
          synchronize: { fd, label in
            syncedLabels.append(label)
            guard fsync(fd) == 0 else {
              throw UncommittedAPFSJournalReconciler.RetirementError.syncFailed(errno)
            }
          }
        )
        XCTAssertEqual(retryOutcome, .reconciled)
        XCTAssertFalse(FileManager.default.fileExists(atPath: pendingMarker.path))
        XCTAssertTrue(syncedLabels.contains("retired-execution-journals"))
        XCTAssertTrue(syncedLabels.contains("execution-journals"))
      }

      // 2. Interruption after moving journal #1 before journal #2 is durably completed on retry.
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let url1 = try writeJournal(built1.data, filename: "\(hist1Hex).jsonl", in: root)
        let url2 = try writeJournal(built2.data, filename: "\(hist2Hex).jsonl", in: root)
        let pendingMarker = root.appendingPathComponent(
          UncommittedAPFSJournalReconciler.pendingRetirementFileName)

        XCTAssertThrowsError(
          try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
            package: makePackage(
              in: root, planDigest: currentPlan.planDigest, bindingDigest: v250BindingDigest),
            workingDirectory: root,
            disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot()),
            afterMoveIndex: { index, _ in
              if index == 0 {
                throw UncommittedAPFSJournalReconciler.RetirementError.syncFailed(EIO)
              }
            }
          )
        )
        XCTAssertTrue(FileManager.default.fileExists(atPath: pendingMarker.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: url1.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: url2.path))

        let retryOutcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
          package: makePackage(
            in: root, planDigest: currentPlan.planDigest, bindingDigest: v250BindingDigest),
          workingDirectory: root,
          disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
        )
        XCTAssertEqual(retryOutcome, .reconciled)
        XCTAssertFalse(FileManager.default.fileExists(atPath: pendingMarker.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: url2.path))
      }

      // 3. Corrupt or symlinked pending-journal-reconciliation.json fails closed.
      for symlinked in [false, true] {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let pendingMarker = root.appendingPathComponent(
          UncommittedAPFSJournalReconciler.pendingRetirementFileName)
        if symlinked {
          let target = root.appendingPathComponent("decoy.json")
          try Data("{}".utf8).write(to: target)
          try FileManager.default.createSymbolicLink(at: pendingMarker, withDestinationURL: target)
        } else {
          try Data("not-json".utf8).write(to: pendingMarker)
          try FileManager.default.setAttributes(
            [.posixPermissions: 0o600], ofItemAtPath: pendingMarker.path)
        }
        XCTAssertThrowsError(
          try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
            package: makePackage(
              in: root, planDigest: currentPlan.planDigest, bindingDigest: v250BindingDigest),
            workingDirectory: root,
            disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
          )
        ) { error in
          XCTAssertEqual(
            error as? UncommittedAPFSJournalReconciler.RetirementError,
            .unsafeOrUnverifiableJournal
          )
        }
      }
    }

    func testLegacyRemovalSettlementPreservesPostRemovalRecoveryMarkersAndClearsPreRemovalMarkers()
      async throws
    {
      let removalDate = Date(timeIntervalSinceNow: -1800)
      let preRemovalDate = removalDate.addingTimeInterval(-300)
      let postRemovalDate = removalDate.addingTimeInterval(300)
      let bootUUID = "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE"

      // Case 1: Legacy removal record (executionJournalsRetired absent) predates a post-removal
      // v2.4.2 journal AND post-removal trapped-space/tight-notch recovery markers.
      // Settlement must retire ONLY the pre-removal journal, keep BOTH post-removal markers,
      // and reconciliation must observe the preserved tight-notch marker and fail closed!
      do {
        let fixture = try makeSubmitFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        let preRemovalHex = String(repeating: "a", count: 64)
        let preRemovalURL = try writeJournal(
          fixture.uncommittedJournal, filename: "\(preRemovalHex).jsonl", in: fixture.destination)
        try FileManager.default.setAttributes(
          [.creationDate: preRemovalDate, .modificationDate: preRemovalDate],
          ofItemAtPath: preRemovalURL.path)

        let removalID = UUID()
        let removalRecord = fixture.destination.appendingPathComponent(
          "removal-\(removalID.uuidString).json")
        try Data(#"{"plan":{"members":[],"targetMacOSBytes":1},"phase":"complete"}"#.utf8)
          .write(to: removalRecord)
        try FileManager.default.setAttributes(
          [.creationDate: removalDate, .modificationDate: removalDate],
          ofItemAtPath: removalRecord.path)

        let postRemovalHex = String(repeating: "b", count: 64)
        let postRemovalURL = try writeJournal(
          fixture.uncommittedJournal, filename: "\(postRemovalHex).jsonl", in: fixture.destination)
        try FileManager.default.setAttributes(
          [.creationDate: postRemovalDate, .modificationDate: postRemovalDate],
          ofItemAtPath: postRemovalURL.path)

        let observation = TrappedSpaceObservation(
          bootSessionUUID: bootUUID,
          storeUUID: Self.macOSStoreUUID,
          containerUUID: Self.macOSContainerUUID,
          partitionOffset: Self.macOSOffset,
          partitionBytes: Self.macOSSize,
          containerCeilingBytes: Self.macOSSize - (2 << 30),
          observedAtUnixSeconds: postRemovalDate.timeIntervalSince1970
        )
        try InstallBootSessionMarker.writeTrappedObservation(observation, in: fixture.destination)
        let tight = InterruptedTightNotchCheckpoint(
          storeUUID: Self.macOSStoreUUID,
          containerUUID: Self.macOSContainerUUID,
          partitionOffset: Self.macOSOffset,
          postNotchPartitionBytes: Self.macOSSize - (64 << 20),
          targetMacOSBytes: Self.macOSSize
        )
        try InstallBootSessionMarker.writeInterruptedTightNotch(tight, in: fixture.destination)

        let trappedPath = fixture.destination.appendingPathComponent(
          InstallBootSessionMarker.trappedObservationFileName
        ).path
        let tightPath = fixture.destination.appendingPathComponent(
          InstallBootSessionMarker.interruptedTightNotchFileName
        ).path
        try FileManager.default.setAttributes(
          [.creationDate: postRemovalDate, .modificationDate: postRemovalDate],
          ofItemAtPath: trappedPath)
        try FileManager.default.setAttributes(
          [.creationDate: postRemovalDate, .modificationDate: postRemovalDate],
          ofItemAtPath: tightPath)

        // Disks delegate tight-notch checks to real file state inside fixture.destination.
        // Pass a benign `ps -axo pid=,lstart=,args=` line so `hasActiveAPFSPreparationProcess()`
        // returns false and the preserved tight-notch checkpoint itself blocks reconciliation.
        let realSafetyProbe = SystemRemovalHostSafetyProbe(
          workingDirectory: fixture.destination,
          activeResizeDetector: ActiveAPFSResizeDetector(runPS: {
            "    1 Mon Jan  1 00:00:00 2026 /sbin/launchd\n"
          })
        )
        XCTAssertFalse(realSafetyProbe.hasActiveAPFSPreparationProcess())
        let executorCalled = LockedFlag()
        let server = ClosedEngineHelperServer(
          workingDirectory: fixture.destination,
          executor: SubmitCheckExecutor {
            executorCalled.set(true)
            return fixture.transcript
          },
          credentialValidator: ReconcilerAcceptingCredentials(),
          removalDisks: ReconcilerTestDisks(
            snapshotValue: makeUntouchedResizeSnapshot(),
            safetyProbe: realSafetyProbe
          ),
          removalAdminValidator: { _ in }
        )
        let handle = try openDirectory(fixture.stagedPackage)
        defer { try? handle.close() }

        do {
          _ = try await server.submit(
            packageDirectory: handle,
            authorization: try MachineOwnerAuthorization(
              username: "owner", password: Data("password".utf8)),
            operation: .install
          )
          XCTFail("Preserved post-removal tight-notch checkpoint must block reconciliation")
        } catch {
          XCTAssertEqual(error as? ClosedEngineHelperError, .earlierInstallRecordUncleared)
        }
        XCTAssertFalse(executorCalled.value)
        XCTAssertFalse(
          FileManager.default.fileExists(atPath: preRemovalURL.path),
          "Pre-removal journal should still be retired by legacy removal settlement")
        XCTAssertTrue(
          FileManager.default.fileExists(atPath: postRemovalURL.path),
          "Post-removal journal must remain intact when tight-notch checkpoint is present")
        XCTAssertTrue(
          FileManager.default.fileExists(atPath: trappedPath),
          "Post-removal trapped-space observation must NOT be cleared by legacy removal")
        XCTAssertTrue(
          FileManager.default.fileExists(atPath: tightPath),
          "Post-removal tight-notch checkpoint must NOT be cleared by legacy removal")
      }

      // Case 2: When ALL journals and BOTH recovery markers predate the legacy removal record,
      // settlement clears both pre-removal recovery markers cleanly.
      do {
        let fixture = try makeSubmitFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        let preRemovalHex = String(repeating: "c", count: 64)
        let preRemovalURL = try writeJournal(
          fixture.uncommittedJournal, filename: "\(preRemovalHex).jsonl", in: fixture.destination)
        try FileManager.default.setAttributes(
          [.creationDate: preRemovalDate, .modificationDate: preRemovalDate],
          ofItemAtPath: preRemovalURL.path)

        let observation = TrappedSpaceObservation(
          bootSessionUUID: bootUUID,
          storeUUID: Self.macOSStoreUUID,
          containerUUID: Self.macOSContainerUUID,
          partitionOffset: Self.macOSOffset,
          partitionBytes: Self.macOSSize,
          containerCeilingBytes: Self.macOSSize - (2 << 30),
          observedAtUnixSeconds: preRemovalDate.timeIntervalSince1970
        )
        try InstallBootSessionMarker.writeTrappedObservation(observation, in: fixture.destination)
        let tight = InterruptedTightNotchCheckpoint(
          storeUUID: Self.macOSStoreUUID,
          containerUUID: Self.macOSContainerUUID,
          partitionOffset: Self.macOSOffset,
          postNotchPartitionBytes: Self.macOSSize - (64 << 20),
          targetMacOSBytes: Self.macOSSize
        )
        try InstallBootSessionMarker.writeInterruptedTightNotch(tight, in: fixture.destination)

        let trappedPath = fixture.destination.appendingPathComponent(
          InstallBootSessionMarker.trappedObservationFileName
        ).path
        let tightPath = fixture.destination.appendingPathComponent(
          InstallBootSessionMarker.interruptedTightNotchFileName
        ).path
        try FileManager.default.setAttributes(
          [.creationDate: preRemovalDate, .modificationDate: preRemovalDate],
          ofItemAtPath: trappedPath)
        try FileManager.default.setAttributes(
          [.creationDate: preRemovalDate, .modificationDate: preRemovalDate],
          ofItemAtPath: tightPath)

        let removalID = UUID()
        let removalRecord = fixture.destination.appendingPathComponent(
          "removal-\(removalID.uuidString).json")
        try Data(#"{"plan":{"members":[],"targetMacOSBytes":1},"phase":"complete"}"#.utf8)
          .write(to: removalRecord)
        try FileManager.default.setAttributes(
          [.creationDate: removalDate, .modificationDate: removalDate],
          ofItemAtPath: removalRecord.path)

        let server = ClosedEngineHelperServer(
          workingDirectory: fixture.destination,
          executor: SubmitCheckExecutor { fixture.transcript },
          credentialValidator: ReconcilerAcceptingCredentials(),
          removalDisks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot()),
          removalAdminValidator: { _ in }
        )
        let handle = try openDirectory(fixture.stagedPackage)
        defer { try? handle.close() }

        let result = try await server.submit(
          packageDirectory: handle,
          authorization: try MachineOwnerAuthorization(
            username: "owner", password: Data("password".utf8)),
          operation: .install
        )
        XCTAssertEqual(result, fixture.transcript)
        XCTAssertFalse(FileManager.default.fileExists(atPath: preRemovalURL.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: trappedPath))
        XCTAssertFalse(FileManager.default.fileExists(atPath: tightPath))
      }
    }

    func testMalformedBooleanFloatAndNegativeNumbersFailClosedInDecoderAndReconciler() throws {
      let currentPlan = makeValidResizeJournal()
      let v250BindingDigest = "sha256:" + String(repeating: "5", count: 64)
      let badHex = String(repeating: "9", count: 64)

      let validLines = String(decoding: currentPlan.data, as: UTF8.self)
        .split(separator: "\n")
        .map(String.init)
      XCTAssertEqual(validLines.count, 4)

      let malformedTranscripts: [String] = [
        // Boolean schema_version
        validLines[0].replacingOccurrences(
          of: "\"schema_version\":1", with: "\"schema_version\":true") + "\n",
        // Float schema_version
        validLines[0].replacingOccurrences(
          of: "\"schema_version\":1", with: "\"schema_version\":1.5") + "\n",
        // Boolean sequence
        validLines[0].replacingOccurrences(of: "\"sequence\":1", with: "\"sequence\":true") + "\n",
        // Float sequence 1.0
        validLines[0].replacingOccurrences(of: "\"sequence\":1", with: "\"sequence\":1.0") + "\n",
        // Float sequence 4.5 on 4th record
        (validLines.prefix(3) + [
          validLines[3].replacingOccurrences(of: "\"sequence\":4", with: "\"sequence\":4.5")
        ]).joined(separator: "\n") + "\n",
        // Negative sequence
        validLines[0].replacingOccurrences(of: "\"sequence\":1", with: "\"sequence\":-1") + "\n",
        // Float offset_bytes in inventory
        [
          validLines[0],
          validLines[1].replacingOccurrences(
            of: "\"offset_bytes\":\(Self.macOSOffset)",
            with: "\"offset_bytes\":\(Self.macOSOffset).5"),
        ].joined(separator: "\n") + "\n",
        // Boolean length_bytes in inventory
        [
          validLines[0],
          validLines[1].replacingOccurrences(
            of: "\"length_bytes\":\(Self.macOSSize)",
            with: "\"length_bytes\":true"),
        ].joined(separator: "\n") + "\n",
      ]

      for sample in malformedTranscripts {
        let data = Data(sample.utf8)
        XCTAssertThrowsError(
          try EngineTranscriptDecoder().decode(data),
          "EngineTranscriptDecoder must reject malformed numeric JSON: \(sample)"
        )
        XCTAssertThrowsError(
          try AppleInstallerTrustCore().validateEngineTranscript(data),
          "validateEngineTranscript must reject malformed numeric JSON: \(sample)"
        )

        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        _ = try writeJournal(data, filename: "\(badHex).jsonl", in: root)

        let scan = UncommittedAPFSJournalReconciler.discoverLegacyJournals(
          in: root,
          expectedDeviceIdentifier: Self.deviceIdentifier,
          expectedStoreIdentifier: Self.storeIdentifier,
          currentBindingDigest: v250BindingDigest
        )
        guard case .scanned(let entries) = scan, entries.count == 1 else {
          return XCTFail("Expected single scanned entry")
        }
        XCTAssertEqual(entries[0].classification, .corruptOrUnsafe)

        XCTAssertThrowsError(
          try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
            package: makePackage(
              in: root, planDigest: currentPlan.planDigest, bindingDigest: v250BindingDigest),
            workingDirectory: root,
            disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
          )
        ) { error in
          XCTAssertEqual(
            error as? UncommittedAPFSJournalReconciler.RetirementError,
            .unsafeOrUnverifiableJournal
          )
        }
      }
    }

    func testPreservedJournalsWithUnsafePerformanceCompanionFailClosed() throws {
      let currentPlan = makeValidResizeJournal()
      let v250BindingDigest = "sha256:" + String(repeating: "5", count: 64)
      let histHex = String(repeating: "7", count: 64)
      let readOnly3 = makeValidJournal(
        candidateKind: "resize",
        sourceIdentifier: "disk0s2",
        candidateOffset: Self.macOSOffset,
        candidateLength: Self.macOSSize,
        planOffset: Self.resizeOffset,
        planLength: Self.resizeLength,
        trailingRecords: []
      )

      // 1. 0-byte preserved historical journal with symlinked .performance.jsonl fails closed.
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let journal = try writeJournal(Data(), filename: "\(histHex).jsonl", in: root)
        let outside = root.appendingPathComponent("outside.jsonl")
        try Data("{}".utf8).write(to: outside)
        let perf = URL(
          fileURLWithPath: journal.path
            + UncommittedAPFSJournalReconciler.performanceCompanionSuffix)
        try FileManager.default.createSymbolicLink(at: perf, withDestinationURL: outside)

        let scan = UncommittedAPFSJournalReconciler.discoverLegacyJournals(
          in: root,
          expectedDeviceIdentifier: Self.deviceIdentifier,
          expectedStoreIdentifier: Self.storeIdentifier,
          currentBindingDigest: v250BindingDigest
        )
        guard case .scanned(let entries) = scan, entries.count == 1 else {
          return XCTFail("Expected single entry")
        }
        XCTAssertEqual(entries[0].classification, .corruptOrUnsafe)

        XCTAssertThrowsError(
          try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
            package: makePackage(
              in: root, planDigest: currentPlan.planDigest, bindingDigest: v250BindingDigest),
            workingDirectory: root,
            disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
          )
        ) { error in
          XCTAssertEqual(
            error as? UncommittedAPFSJournalReconciler.RetirementError,
            .unsafePerformanceCompanion
          )
        }
      }

      // 2. 3-record preserved historical journal with group-readable (0644) .performance.jsonl
      //    fails closed.
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let journal = try writeJournal(readOnly3.data, filename: "\(histHex).jsonl", in: root)
        let perf = URL(
          fileURLWithPath: journal.path
            + UncommittedAPFSJournalReconciler.performanceCompanionSuffix)
        try Data("{\"stage\":\"preflight\"}\n".utf8).write(to: perf)
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: perf.path)

        let scan = UncommittedAPFSJournalReconciler.discoverLegacyJournals(
          in: root,
          expectedDeviceIdentifier: Self.deviceIdentifier,
          expectedStoreIdentifier: Self.storeIdentifier,
          currentBindingDigest: v250BindingDigest
        )
        guard case .scanned(let entries) = scan, entries.count == 1 else {
          return XCTFail("Expected single entry")
        }
        XCTAssertEqual(entries[0].classification, .corruptOrUnsafe)

        XCTAssertThrowsError(
          try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
            package: makePackage(
              in: root, planDigest: currentPlan.planDigest, bindingDigest: v250BindingDigest),
            workingDirectory: root,
            disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
          )
        ) { error in
          XCTAssertEqual(
            error as? UncommittedAPFSJournalReconciler.RetirementError,
            .unsafePerformanceCompanion
          )
        }
      }
    }

    func testPostMarkerTOCTOUAndCompanionIdentityMismatchFailClosedWithoutMovingFiles() throws {
      let currentPlan = makeValidResizeJournal()
      let v250BindingDigest = "sha256:" + String(repeating: "5", count: 64)
      let histHex = String(repeating: "2", count: 64)
      let siblingHex = String(repeating: "3", count: 64)

      let reconcilable = makeValidJournal(
        candidateKind: "resize",
        sourceIdentifier: "disk0s2",
        candidateOffset: Self.macOSOffset,
        candidateLength: Self.macOSSize,
        planOffset: Self.resizeOffset,
        planLength: Self.resizeLength,
        engineDigest: Self.sha256(Data("engine-v242".utf8)),
        metadataDigest: Self.sha256(Data("metadata-v242".utf8)),
        payloadDigest: Self.sha256(Data("payload-v242".utf8)),
        engineVersion: "v0.9.2-omarchy.20261201.v242"
      )
      let readOnlySibling = makeValidJournal(
        candidateKind: "resize",
        sourceIdentifier: "disk0s2",
        candidateOffset: Self.macOSOffset,
        candidateLength: Self.macOSSize,
        planOffset: Self.resizeOffset,
        planLength: Self.resizeLength,
        engineDigest: Self.sha256(Data("engine-v242".utf8)),
        metadataDigest: Self.sha256(Data("metadata-v242".utf8)),
        payloadDigest: Self.sha256(Data("payload-v242".utf8)),
        engineVersion: "v0.9.2-omarchy.20261201.v242",
        trailingRecords: []
      )

      // 1. Sibling journal mutated AFTER archive creation + pending-marker write (before first
      //    renameat) must fail closed, clean up the pending marker & empty archive, and move nothing.
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let histURL = try writeJournal(reconcilable.data, filename: "\(histHex).jsonl", in: root)
        let siblingURL = try writeJournal(
          readOnlySibling.data, filename: "\(siblingHex).jsonl", in: root)
        let pendingMarker = root.appendingPathComponent(
          UncommittedAPFSJournalReconciler.pendingRetirementFileName)

        XCTAssertThrowsError(
          try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
            package: makePackage(
              in: root, planDigest: currentPlan.planDigest, bindingDigest: v250BindingDigest),
            workingDirectory: root,
            disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot()),
            beforeFirstMove: {
              try reconcilable.data.write(to: siblingURL)
              try FileManager.default.setAttributes(
                [.posixPermissions: 0o600], ofItemAtPath: siblingURL.path)
            }
          )
        ) { error in
          XCTAssertEqual(
            error as? UncommittedAPFSJournalReconciler.RetirementError,
            .journalChangedBeforeRename
          )
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: histURL.path))
        XCTAssertFalse(
          FileManager.default.fileExists(atPath: pendingMarker.path),
          "Pending marker must be cleaned up when abort occurs before any file moves")
        let retiredDir = root.appendingPathComponent(
          "retired-execution-journals", isDirectory: true)
        let archives = try FileManager.default.contentsOfDirectory(
          at: retiredDir, includingPropertiesForKeys: nil)
        XCTAssertTrue(archives.isEmpty, "Empty archive must be cleaned up on pre-move abort")
      }

      // 2. Companion .performance.jsonl replaced in-place with same size AFTER pending-marker write
      //    must fail closed with .journalChangedBeforeRename without moving primary or companion.
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let histURL = try writeJournal(reconcilable.data, filename: "\(histHex).jsonl", in: root)
        let perfURL = URL(
          fileURLWithPath: histURL.path
            + UncommittedAPFSJournalReconciler.performanceCompanionSuffix)
        let originalPerf = Data("{\"stage\":\"prepare_a\"}\n".utf8)
        let alteredPerf = Data("{\"stage\":\"prepare_b\"}\n".utf8)
        XCTAssertEqual(originalPerf.count, alteredPerf.count)
        try originalPerf.write(to: perfURL)
        try FileManager.default.setAttributes(
          [.posixPermissions: 0o600], ofItemAtPath: perfURL.path)

        XCTAssertThrowsError(
          try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
            package: makePackage(
              in: root, planDigest: currentPlan.planDigest, bindingDigest: v250BindingDigest),
            workingDirectory: root,
            disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot()),
            beforeFirstMove: {
              let fh = try FileHandle(forWritingTo: perfURL)
              try fh.seek(toOffset: 0)
              try fh.write(contentsOf: alteredPerf)
              try fh.close()
            }
          )
        ) { error in
          XCTAssertEqual(
            error as? UncommittedAPFSJournalReconciler.RetirementError,
            .journalChangedBeforeRename
          )
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: histURL.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: perfURL.path))
      }
    }

    func testPendingRetirementRecoveryFailsClosedOnMissingOrAlteredFileAndUnifiesCompanionCrash()
      throws
    {
      let currentPlan = makeValidResizeJournal()
      let v250BindingDigest = "sha256:" + String(repeating: "5", count: 64)
      let hist1Hex = String(repeating: "1", count: 64)
      let hist2Hex = String(repeating: "2", count: 64)

      let built1 = makeValidJournal(
        candidateKind: "resize",
        sourceIdentifier: "disk0s2",
        candidateOffset: Self.macOSOffset,
        candidateLength: Self.macOSSize,
        planOffset: Self.resizeOffset,
        planLength: Self.resizeLength,
        engineDigest: Self.sha256(Data("engine-1".utf8)),
        metadataDigest: Self.sha256(Data("metadata-1".utf8)),
        payloadDigest: Self.sha256(Data("payload-1".utf8)),
        engineVersion: "v0.9.2-omarchy.20261201.v1"
      )
      let built2 = makeValidJournal(
        candidateKind: "resize",
        sourceIdentifier: "disk0s2",
        candidateOffset: Self.macOSOffset,
        candidateLength: Self.macOSSize,
        planOffset: Self.resizeOffset,
        planLength: Self.resizeLength,
        engineDigest: Self.sha256(Data("engine-2".utf8)),
        metadataDigest: Self.sha256(Data("metadata-2".utf8)),
        payloadDigest: Self.sha256(Data("payload-2".utf8)),
        engineVersion: "v0.9.2-omarchy.20261201.v2"
      )

      // 1. Pending lists [A, B]; A is archived, B disappears from BOTH active & archive ->
      //    recovery must fail closed and RETAIN pending-journal-reconciliation.json.
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        _ = try writeJournal(built1.data, filename: "\(hist1Hex).jsonl", in: root)
        let url2 = try writeJournal(built2.data, filename: "\(hist2Hex).jsonl", in: root)
        let pendingMarker = root.appendingPathComponent(
          UncommittedAPFSJournalReconciler.pendingRetirementFileName)

        XCTAssertThrowsError(
          try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
            package: makePackage(
              in: root, planDigest: currentPlan.planDigest, bindingDigest: v250BindingDigest),
            workingDirectory: root,
            disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot()),
            afterMoveIndex: { index, _ in
              if index == 0 {
                throw UncommittedAPFSJournalReconciler.RetirementError.syncFailed(EIO)
              }
            }
          )
        )
        // Delete B from execution-journals/ so B is missing from both active and archive.
        try FileManager.default.removeItem(at: url2)

        XCTAssertThrowsError(
          try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
            package: makePackage(
              in: root, planDigest: currentPlan.planDigest, bindingDigest: v250BindingDigest),
            workingDirectory: root,
            disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
          )
        ) { error in
          XCTAssertEqual(
            error as? UncommittedAPFSJournalReconciler.RetirementError,
            .unsafeOrUnverifiableJournal
          )
        }
        XCTAssertTrue(
          FileManager.default.fileExists(atPath: pendingMarker.path),
          "Pending marker must be retained when a manifest entry is missing from both directories")
      }

      // 2. Crash AFTER moving .performance.jsonl and BEFORE moving primary .jsonl ->
      //    recovery restores companion back to execution-journals/, removes empty archive,
      //    and retires primary + companion together into ONE archive (never split across two).
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let histURL = try writeJournal(built1.data, filename: "\(hist1Hex).jsonl", in: root)
        let perfURL = URL(
          fileURLWithPath: histURL.path
            + UncommittedAPFSJournalReconciler.performanceCompanionSuffix)
        let perfData = Data("{\"stage\":\"prepare_target\"}\n".utf8)
        try perfData.write(to: perfURL)
        try FileManager.default.setAttributes(
          [.posixPermissions: 0o600], ofItemAtPath: perfURL.path)
        let pendingMarker = root.appendingPathComponent(
          UncommittedAPFSJournalReconciler.pendingRetirementFileName)

        XCTAssertThrowsError(
          try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
            package: makePackage(
              in: root, planDigest: currentPlan.planDigest, bindingDigest: v250BindingDigest),
            workingDirectory: root,
            disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot()),
            afterCompanionMove: { _, _ in
              throw UncommittedAPFSJournalReconciler.RetirementError.syncFailed(EIO)
            }
          )
        )
        XCTAssertTrue(FileManager.default.fileExists(atPath: pendingMarker.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: histURL.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: perfURL.path))

        let retryOutcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
          package: makePackage(
            in: root, planDigest: currentPlan.planDigest, bindingDigest: v250BindingDigest),
          workingDirectory: root,
          disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
        )
        XCTAssertEqual(retryOutcome, .reconciled)
        XCTAssertFalse(FileManager.default.fileExists(atPath: pendingMarker.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: histURL.path))

        let retiredDir = root.appendingPathComponent(
          "retired-execution-journals", isDirectory: true)
        let archives = try FileManager.default.contentsOfDirectory(
          at: retiredDir, includingPropertiesForKeys: nil)
        XCTAssertEqual(
          archives.count, 1,
          "Companion and primary must retire together in a single archive, never split across two")
        XCTAssertEqual(
          try Data(contentsOf: archives[0].appendingPathComponent("\(hist1Hex).jsonl")),
          built1.data
        )
        XCTAssertEqual(
          try Data(
            contentsOf: archives[0].appendingPathComponent(
              "\(hist1Hex).jsonl\(UncommittedAPFSJournalReconciler.performanceCompanionSuffix)")),
          perfData
        )
      }

      // 3. Second interruption during zero-primary pending recovery (sync failure AFTER restoring
      //    companion, BEFORE unlinking pending-journal-reconciliation.json) must keep the empty
      //    archive intact until the pending marker is durably unlinked, so a third retry succeeds.
      do {
        let root = try makeWorkingDirectory()
        defer { try? FileManager.default.removeItem(at: root) }
        let histURL = try writeJournal(built1.data, filename: "\(hist1Hex).jsonl", in: root)
        let perfURL = URL(
          fileURLWithPath: histURL.path
            + UncommittedAPFSJournalReconciler.performanceCompanionSuffix)
        let perfData = Data("{\"stage\":\"prepare_target\"}\n".utf8)
        try perfData.write(to: perfURL)
        try FileManager.default.setAttributes(
          [.posixPermissions: 0o600], ofItemAtPath: perfURL.path)
        let pendingMarker = root.appendingPathComponent(
          UncommittedAPFSJournalReconciler.pendingRetirementFileName)

        XCTAssertThrowsError(
          try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
            package: makePackage(
              in: root, planDigest: currentPlan.planDigest, bindingDigest: v250BindingDigest),
            workingDirectory: root,
            disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot()),
            afterCompanionMove: { _, _ in
              throw UncommittedAPFSJournalReconciler.RetirementError.syncFailed(EIO)
            }
          )
        )

        // Second interruption: fail fsync on execution-journals before pending marker unlinks.
        XCTAssertThrowsError(
          try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
            package: makePackage(
              in: root, planDigest: currentPlan.planDigest, bindingDigest: v250BindingDigest),
            workingDirectory: root,
            disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot()),
            synchronize: { fd, label in
              if label == "execution-journals" {
                throw UncommittedAPFSJournalReconciler.RetirementError.syncFailed(EIO)
              }
              guard fsync(fd) == 0 else {
                throw UncommittedAPFSJournalReconciler.RetirementError.syncFailed(errno)
              }
            }
          )
        ) { error in
          XCTAssertEqual(
            error as? UncommittedAPFSJournalReconciler.RetirementError,
            .syncFailed(EIO)
          )
        }
        XCTAssertTrue(
          FileManager.default.fileExists(atPath: pendingMarker.path),
          "Pending marker must survive failed recovery sync")
        let retiredDir = root.appendingPathComponent(
          "retired-execution-journals", isDirectory: true)
        let archivesAfterSecondCrash = try FileManager.default.contentsOfDirectory(
          at: retiredDir, includingPropertiesForKeys: nil)
        XCTAssertEqual(
          archivesAfterSecondCrash.count, 1,
          "Empty archive must NOT be pruned until pending marker unlink is durable")

        // Third retry succeeds cleanly, unlinks pending marker, prunes empty archive, and retires
        // primary + companion together into one archive.
        let finalOutcome = try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
          package: makePackage(
            in: root, planDigest: currentPlan.planDigest, bindingDigest: v250BindingDigest),
          workingDirectory: root,
          disks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot())
        )
        XCTAssertEqual(finalOutcome, .reconciled)
        XCTAssertFalse(FileManager.default.fileExists(atPath: pendingMarker.path))
        let finalArchives = try FileManager.default.contentsOfDirectory(
          at: retiredDir, includingPropertiesForKeys: nil)
        XCTAssertEqual(finalArchives.count, 1)
        XCTAssertEqual(
          try Data(contentsOf: finalArchives[0].appendingPathComponent("\(hist1Hex).jsonl")),
          built1.data
        )
        XCTAssertEqual(
          try Data(
            contentsOf: finalArchives[0].appendingPathComponent(
              "\(hist1Hex).jsonl\(UncommittedAPFSJournalReconciler.performanceCompanionSuffix)")),
          perfData
        )
      }
    }

    func testFreeSpaceRemovalResolvesPendingInstallReconciliationBeforeRetiringJournals()
      async throws
    {
      // 1. Interrupted `.free` reconciliation (companion moved, primary still active, pending
      //    manifest present) followed by free-space removal (package-installed helper keeping
      //    workingDirectory) -> removal resolves pending manifest first, retires execution-journals
      //    intact, and leaves the subsequent install clean with no dangling pending marker.
      do {
        let fixture = try makeSubmitFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        let freeBuilt = makeValidJournal(
          candidateKind: "free",
          sourceIdentifier: "disk0s3",
          candidateOffset: Self.macOSOffset + Self.macOSSize,
          candidateLength: 80_000_000_000,
          planOffset: Self.macOSOffset + Self.macOSSize,
          planLength: 80_000_000_000,
          engineDigest: Self.sha256(Data("engine-free".utf8)),
          metadataDigest: Self.sha256(Data("metadata-free".utf8)),
          payloadDigest: Self.sha256(Data("payload-free".utf8)),
          engineVersion: "v0.9.2-omarchy.20261201.free"
        )
        let freeHex = String(repeating: "f", count: 64)
        let freeJournalURL = try writeJournal(
          freeBuilt.data, filename: "\(freeHex).jsonl", in: fixture.destination)
        let perfURL = URL(
          fileURLWithPath: freeJournalURL.path
            + UncommittedAPFSJournalReconciler.performanceCompanionSuffix)
        let perfData = Data("{\"stage\":\"free_prepare\"}\n".utf8)
        try perfData.write(to: perfURL)
        try FileManager.default.setAttributes(
          [.posixPermissions: 0o600], ofItemAtPath: perfURL.path)

        var freeSnapshot = makeUntouchedResizeSnapshot()
        freeSnapshot = RemovalSnapshot(
          disk: freeSnapshot.disk,
          devicePath: freeSnapshot.devicePath,
          diskSize: freeSnapshot.diskSize + 100_000_000_000,
          macOSStoreUUID: freeSnapshot.macOSStoreUUID,
          macOSContainerUUID: freeSnapshot.macOSContainerUUID,
          partitions: [
            freeSnapshot.partitions[0],
            freeSnapshot.partitions[1],
            RemovalPartition(
              identifier: "disk0s3", uuid: Self.recoveryUUID, type: "Apple_APFS_Recovery",
              offset: Self.macOSOffset + Self.macOSSize + 100_000_000_000,
              size: Self.recoverySize, name: ""),
          ],
          containers: freeSnapshot.containers,
          macOSContainerCeiling: freeSnapshot.macOSContainerCeiling
        )
        let v250BindingDigest = "sha256:" + String(repeating: "5", count: 64)
        XCTAssertThrowsError(
          try UncommittedAPFSJournalReconciler.reconcileIfUnchanged(
            package: makePackage(
              in: fixture.destination,
              planDigest: fixture.planDigest,
              bindingDigest: v250BindingDigest),
            workingDirectory: fixture.destination,
            disks: ReconcilerTestDisks(snapshotValue: freeSnapshot),
            afterCompanionMove: { _, _ in
              throw UncommittedAPFSJournalReconciler.RetirementError.syncFailed(EIO)
            }
          )
        )
        let pendingMarker = fixture.destination.appendingPathComponent(
          UncommittedAPFSJournalReconciler.pendingRetirementFileName)
        XCTAssertTrue(FileManager.default.fileExists(atPath: pendingMarker.path))

        // Run free-space removal using package-installed helper (keeps workingDirectory).
        let removalServer = ClosedEngineHelperServer(
          workingDirectory: fixture.destination,
          executor: SubmitCheckExecutor { fixture.transcript },
          credentialValidator: ReconcilerAcceptingCredentials(),
          removalDisks: FakeRemovalDisk(RemovalFixtures.freeSpaceOnly(), install: nil),
          removalAdminValidator: { _ in },
          selfUninstaller: NoHelperSelfUninstall()
        )
        let review = try await removalServer.removal(
          ticketID: nil, confirmation: "", authorization: nil)
        let ticket = try XCTUnwrap(review.ticket)
        let reply = try await removalServer.removal(
          ticketID: ticket.id,
          confirmation: ticket.confirmation,
          authorization: try MachineOwnerAuthorization(
            username: "owner", password: Data("password".utf8))
        )
        XCTAssertTrue(reply.completed)
        XCTAssertFalse(
          FileManager.default.fileExists(atPath: pendingMarker.path),
          "Removal must finalize pending install reconciliation before retiring execution-journals")
        let retiredRemovalDir = fixture.destination
          .appendingPathComponent("retired-execution-journals", isDirectory: true)
          .appendingPathComponent(ticket.id.uuidString, isDirectory: true)
        XCTAssertEqual(
          try Data(contentsOf: retiredRemovalDir.appendingPathComponent("\(freeHex).jsonl")),
          freeBuilt.data
        )
        XCTAssertEqual(
          try Data(
            contentsOf: retiredRemovalDir.appendingPathComponent(
              "\(freeHex).jsonl\(UncommittedAPFSJournalReconciler.performanceCompanionSuffix)")),
          perfData
        )

        // Subsequent install succeeds cleanly without hitting any dangling pending manifest.
        let installServer = ClosedEngineHelperServer(
          workingDirectory: fixture.destination,
          executor: SubmitCheckExecutor { fixture.transcript },
          credentialValidator: ReconcilerAcceptingCredentials(),
          removalDisks: ReconcilerTestDisks(snapshotValue: makeUntouchedResizeSnapshot()),
          removalAdminValidator: { _ in }
        )
        let handle = try openDirectory(fixture.stagedPackage)
        defer { try? handle.close() }
        let result = try await installServer.submit(
          packageDirectory: handle,
          authorization: try MachineOwnerAuthorization(
            username: "owner", password: Data("password".utf8)),
          operation: .install
        )
        XCTAssertEqual(result, fixture.transcript)
      }

      // 2. Corrupt pending-journal-reconciliation.json fails closed on removal without
      //    retiring execution-journals or deleting the pending marker.
      do {
        let fixture = try makeSubmitFixture()
        defer { try? FileManager.default.removeItem(at: fixture.root) }

        let journalURL = try writeJournal(
          fixture.uncommittedJournal,
          filename: "\(fixture.bindingHex).jsonl",
          in: fixture.destination
        )
        let pendingMarker = fixture.destination.appendingPathComponent(
          UncommittedAPFSJournalReconciler.pendingRetirementFileName)
        try Data("not-valid-manifest".utf8).write(to: pendingMarker)
        try FileManager.default.setAttributes(
          [.posixPermissions: 0o600], ofItemAtPath: pendingMarker.path)

        let removalServer = ClosedEngineHelperServer(
          workingDirectory: fixture.destination,
          executor: SubmitCheckExecutor { fixture.transcript },
          credentialValidator: ReconcilerAcceptingCredentials(),
          removalDisks: FakeRemovalDisk(RemovalFixtures.freeSpaceOnly(), install: nil),
          removalAdminValidator: { _ in }
        )
        do {
          _ = try await removalServer.removal(ticketID: nil, confirmation: "", authorization: nil)
          XCTFail("Corrupt pending reconciliation manifest must refuse removal")
        } catch is RemovalFailure {
          // Expected fail-closed refusal.
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: pendingMarker.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: journalURL.path))
      }
    }

    func testLegacyRemovalSettlementPreservesRecoveryMarkerReplacedDuringRetirement() throws {
      let root = try makeWorkingDirectory()
      defer { try? FileManager.default.removeItem(at: root) }

      let removalDate = Date(timeIntervalSinceNow: -1800)
      let preRemovalDate = removalDate.addingTimeInterval(-300)
      let bootUUID = "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE"

      let preRemovalHex = String(repeating: "a", count: 64)
      let preRemovalURL = try writeJournal(
        makeValidResizeJournal().data, filename: "\(preRemovalHex).jsonl", in: root)
      try FileManager.default.setAttributes(
        [.creationDate: preRemovalDate, .modificationDate: preRemovalDate],
        ofItemAtPath: preRemovalURL.path)

      let oldObs = TrappedSpaceObservation(
        bootSessionUUID: bootUUID,
        storeUUID: Self.macOSStoreUUID,
        containerUUID: Self.macOSContainerUUID,
        partitionOffset: Self.macOSOffset,
        partitionBytes: Self.macOSSize,
        containerCeilingBytes: Self.macOSSize - (2 << 30),
        observedAtUnixSeconds: preRemovalDate.timeIntervalSince1970
      )
      try InstallBootSessionMarker.writeTrappedObservation(oldObs, in: root)
      let trappedURL = root.appendingPathComponent(
        InstallBootSessionMarker.trappedObservationFileName)
      try FileManager.default.setAttributes(
        [.creationDate: preRemovalDate, .modificationDate: preRemovalDate],
        ofItemAtPath: trappedURL.path)

      let removalID = UUID()
      let removalRecord = root.appendingPathComponent("removal-\(removalID.uuidString).json")
      try Data(#"{"plan":{"members":[],"targetMacOSBytes":1},"phase":"complete"}"#.utf8)
        .write(to: removalRecord)
      try FileManager.default.setAttributes(
        [.creationDate: removalDate, .modificationDate: removalDate],
        ofItemAtPath: removalRecord.path)

      let newObs = TrappedSpaceObservation(
        bootSessionUUID: "BBBBBBBB-CCCC-4DDD-8EEE-FFFFFFFFFFFF",
        storeUUID: Self.macOSStoreUUID,
        containerUUID: Self.macOSContainerUUID,
        partitionOffset: Self.macOSOffset,
        partitionBytes: Self.macOSSize,
        containerCeilingBytes: Self.macOSSize - (4 << 30),
        observedAtUnixSeconds: Date().timeIntervalSince1970
      )
      var replacedOnce = false

      try settleCompletedRemoval(
        removalRecord,
        in: root,
        synchronize: { dir in
          if !replacedOnce {
            replacedOnce = true
            // Simulate a newer trapped-space observation replacing the old file while
            // legacy journal retirement is in progress.
            try InstallBootSessionMarker.writeTrappedObservation(newObs, in: root)
          }
          try synchronizeDirectory(dir)
        }
      )

      if case .present(let kept, _) = InstallBootSessionMarker.readTrappedObservation(in: root) {
        XCTAssertEqual(
          kept, newObs,
          "Legacy settlement must not unlink a recovery marker replaced after eligibility check")
      } else {
        XCTFail("Replaced recovery marker must be preserved untouched")
      }
    }

    func testUpperHalfUInt64ValuesPassExactIntValidationWhileOverflowFailsClosed() throws {
      let upperHalfCases: [(offset: UInt64, length: UInt64)] = [
        (offset: UInt64(Int64.max) + 1, length: 107_374_182_400),
        (offset: 0, length: UInt64.max),
      ]
      for sample in upperHalfCases {
        let layoutDigest = Self.lengthPrefixedDigest(
          [
            Self.storeIdentifier, "free", "disk0s3", String(sample.offset), String(sample.length),
          ],
          prefix: "sha256:"
        )
        let lines = [
          Self.jsonLine([
            "schema_version": 1,
            "sequence": 1,
            "type": "inspection",
            "payload": [
              "device_identifier": Self.deviceIdentifier,
              "support": "supported",
            ],
          ]),
          #"{"payload":{"candidates":[{"kind":"free","length_bytes":\#(sample.length),"minimum_container_bytes":0,"minimum_install_bytes":67501226240,"offset_bytes":\#(sample.offset),"source_identifier":"disk0s3"}],"layout_digest":"\#(layoutDigest)","system_store_identifier":"\#(Self.storeIdentifier)"},"schema_version":1,"sequence":2,"type":"inventory"}"#,
        ]
        let transcript = Data((lines.joined(separator: "\n") + "\n").utf8)
        let envelopes = try EngineTranscriptDecoder().decode(transcript)
        XCTAssertEqual(envelopes.count, 2)
        if case .inventory(let inventory) = envelopes[1].message {
          XCTAssertEqual(inventory.candidates.first?.offsetBytes, sample.offset)
          XCTAssertEqual(inventory.candidates.first?.lengthBytes, sample.length)
        } else {
          XCTFail("Expected inventory envelope")
        }
      }

      // 2^64 (18446744073709551616) must fail closed.
      let overflowLayout = Self.lengthPrefixedDigest(
        [Self.storeIdentifier, "free", "disk0s3", "18446744073709551616", "107374182400"],
        prefix: "sha256:"
      )
      let overflowLines = [
        Self.jsonLine([
          "schema_version": 1,
          "sequence": 1,
          "type": "inspection",
          "payload": [
            "device_identifier": Self.deviceIdentifier,
            "support": "supported",
          ],
        ]),
        #"{"payload":{"candidates":[{"kind":"free","length_bytes":107374182400,"minimum_container_bytes":0,"minimum_install_bytes":67501226240,"offset_bytes":18446744073709551616,"source_identifier":"disk0s3"}],"layout_digest":"\#(overflowLayout)","system_store_identifier":"\#(Self.storeIdentifier)"},"schema_version":1,"sequence":2,"type":"inventory"}"#,
      ]
      XCTAssertThrowsError(
        try EngineTranscriptDecoder().decode(
          Data((overflowLines.joined(separator: "\n") + "\n").utf8))
      )
    }

    // MARK: - Helpers

    private struct BuiltJournal {
      let data: Data
      let planDigest: String
      let layoutDigest: String
      let engineDigest: String
      let metadataDigest: String
      let payloadDigest: String
      let engineVersion: String
      let requiredHumanSteps: [String]
    }

    private func makeWorkingDirectory() throws -> URL {
      let url = FileManager.default.temporaryDirectory
        .appendingPathComponent(
          "uncommitted-apfs-reconciler-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(
        at: url,
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
      return url
    }

    private func writeJournal(
      _ data: Data,
      filename: String = "\(bindingHex).jsonl",
      in workingDirectory: URL,
      permissions: Int = 0o600
    ) throws -> URL {
      let dir = workingDirectory.appendingPathComponent("execution-journals", isDirectory: true)
      if !FileManager.default.fileExists(atPath: dir.path) {
        try FileManager.default.createDirectory(
          at: dir,
          withIntermediateDirectories: false,
          attributes: [.posixPermissions: 0o700]
        )
      }
      let url = dir.appendingPathComponent(filename)
      try data.write(to: url)
      try FileManager.default.setAttributes(
        [.posixPermissions: permissions], ofItemAtPath: url.path)
      return url
    }

    private func makeValidResizeJournal() -> BuiltJournal {
      makeValidJournal(
        candidateKind: "resize",
        sourceIdentifier: "disk0s2",
        candidateOffset: Self.macOSOffset,
        candidateLength: Self.macOSSize,
        planOffset: Self.resizeOffset,
        planLength: Self.resizeLength
      )
    }

    private func makeValidJournal(
      deviceIdentifier: String = deviceIdentifier,
      storeIdentifier: String = storeIdentifier,
      candidateKind: String,
      sourceIdentifier: String,
      candidateOffset: UInt64,
      candidateLength: UInt64,
      planOffset: UInt64,
      planLength: UInt64,
      engineDigest: String = sha256(Data("engine-a".utf8)),
      metadataDigest: String = sha256(Data("metadata".utf8)),
      payloadDigest: String = sha256(Data("payload-a".utf8)),
      engineVersion: String = "v0.9.2-omarchy.20261210.011d17428953",
      requiredHumanSteps: [String] = ["enterOneTrueRecovery", "authenticateMachineOwner"],
      identityDigest: String? = nil,
      repairManifestDigest: String? = nil,
      minimumInstallBytes: UInt64? = nil,
      trailingRecords: [(type: String, payload: [String: Any])]? = nil
    ) -> BuiltJournal {
      var layoutFields = [
        storeIdentifier, candidateKind, sourceIdentifier,
        String(candidateOffset), String(candidateLength),
      ]
      if ["repair", "replace"].contains(candidateKind), let identityDigest {
        layoutFields.append(identityDigest)
      }
      let layoutDigest = Self.lengthPrefixedDigest(layoutFields, prefix: "sha256:")

      var planFields = [
        deviceIdentifier, storeIdentifier, layoutDigest, candidateKind, sourceIdentifier,
        String(planOffset), String(planLength), engineVersion,
        engineDigest, metadataDigest, payloadDigest,
      ]
      if let repairManifestDigest {
        planFields.append(repairManifestDigest)
      }
      planFields.append(requiredHumanSteps.joined(separator: ","))
      let planDigest = Self.lengthPrefixedDigest(planFields, prefix: "")

      var candidateObj: [String: Any] = [
        "kind": candidateKind,
        "source_identifier": sourceIdentifier,
        "offset_bytes": candidateOffset,
        "length_bytes": candidateLength,
        "minimum_install_bytes": minimumInstallBytes
          ?? (candidateKind == "repair" ? candidateLength : 67_501_226_240),
        "minimum_container_bytes": candidateKind == "resize" ? 100_000_000_000 : 0,
      ]
      if let identityDigest {
        candidateObj["identity_digest"] = identityDigest
      }

      var planPayload: [String: Any] = [
        "candidate_kind": candidateKind,
        "device_identifier": deviceIdentifier,
        "engine_digest": engineDigest,
        "engine_version": engineVersion,
        "layout_digest": layoutDigest,
        "length_bytes": planLength,
        "metadata_digest": metadataDigest,
        "offset_bytes": planOffset,
        "payload_digest": payloadDigest,
        "plan_digest": planDigest,
        "required_human_steps": requiredHumanSteps,
        "source_identifier": sourceIdentifier,
        "store_identifier": storeIdentifier,
      ]
      if let repairManifestDigest {
        planPayload["repair_manifest_digest"] = repairManifestDigest
      }

      var lines = [
        Self.jsonLine([
          "schema_version": 1,
          "sequence": 1,
          "type": "inspection",
          "payload": [
            "device_identifier": deviceIdentifier,
            "support": "supported",
          ],
        ]),
        Self.jsonLine([
          "schema_version": 1,
          "sequence": 2,
          "type": "inventory",
          "payload": [
            "candidates": [candidateObj],
            "layout_digest": layoutDigest,
            "system_store_identifier": storeIdentifier,
          ],
        ]),
        Self.jsonLine([
          "schema_version": 1,
          "sequence": 3,
          "type": "plan",
          "payload": planPayload,
        ]),
      ]
      let tail =
        trailingRecords ?? [
          ("event", ["name": "apfs_preparation_started"])
        ]
      for (offset, item) in tail.enumerated() {
        var payload = item.payload
        payload["plan_digest"] = planDigest
        lines.append(
          Self.jsonLine([
            "schema_version": 1,
            "sequence": 4 + offset,
            "type": item.type,
            "payload": payload,
          ]))
      }
      let data = Data((lines.joined(separator: "\n") + "\n").utf8)
      // Assert every fixture built here is accepted by the real EngineTranscriptDecoder.
      XCTAssertNoThrow(try EngineTranscriptDecoder().decode(data))
      return BuiltJournal(
        data: data,
        planDigest: planDigest,
        layoutDigest: layoutDigest,
        engineDigest: engineDigest,
        metadataDigest: metadataDigest,
        payloadDigest: payloadDigest,
        engineVersion: engineVersion,
        requiredHumanSteps: requiredHumanSteps
      )
    }

    private func makeUntouchedResizeSnapshot() -> RemovalSnapshot {
      RemovalSnapshot(
        disk: Self.storeIdentifier,
        devicePath: "/dev/\(Self.storeIdentifier)",
        diskSize: Self.diskSize,
        macOSStoreUUID: Self.macOSStoreUUID,
        macOSContainerUUID: Self.macOSContainerUUID,
        partitions: [
          RemovalPartition(
            identifier: "disk0s1", uuid: Self.iscUUID, type: "Apple_APFS_ISC",
            offset: Self.iscOffset, size: Self.iscSize, name: ""),
          RemovalPartition(
            identifier: "disk0s2", uuid: Self.macOSStoreUUID, type: "Apple_APFS",
            offset: Self.macOSOffset, size: Self.macOSSize, name: ""),
          RemovalPartition(
            identifier: "disk0s3", uuid: Self.recoveryUUID, type: "Apple_APFS_Recovery",
            offset: Self.recoveryOffset, size: Self.recoverySize, name: ""),
        ],
        containers: [
          RemovalContainer(
            uuid: Self.macOSContainerUUID,
            storeUUID: Self.macOSStoreUUID,
            volumes: [
              RemovalVolume(uuid: UUID().uuidString, name: "Macintosh HD", roles: ["System"])
            ]
          )
        ],
        macOSContainerCeiling: Self.macOSSize
      )
    }

    private func makePackage(
      in workingDirectory: URL,
      planDigest: String,
      deviceIdentifier: String = deviceIdentifier,
      storeIdentifier: String = storeIdentifier,
      bindingDigest: String = bindingDigest
    ) -> ImportedEngineHandoffPackage {
      let pkg = workingDirectory.appendingPathComponent(
        "pkg-\(UUID().uuidString)", isDirectory: true)
      return ImportedEngineHandoffPackage(
        packageURL: pkg,
        manifestURL: pkg.appendingPathComponent("manifest.json"),
        requestURL: pkg.appendingPathComponent("request.json"),
        identityURL: pkg.appendingPathComponent("identity.json"),
        engineURL: pkg.appendingPathComponent("engine.tgz"),
        metadataURL: pkg.appendingPathComponent("installer_data.json"),
        payloadURL: pkg.appendingPathComponent("payload.zip"),
        bindingDigest: bindingDigest,
        planDigest: planDigest,
        deviceIdentifier: deviceIdentifier,
        storeIdentifier: storeIdentifier
      )
    }

    private struct SubmitFixture {
      let root: URL
      let destination: URL
      let stagedPackage: URL
      let uncommittedJournal: Data
      let transcript: Data
      let bindingHex: String
      let planDigest: String
      let deviceIdentifier: String
      let storeIdentifier: String
    }

    private func makeSubmitFixture() throws -> SubmitFixture {
      let root = try makeWorkingDirectory()
      let source = root.appendingPathComponent("source", isDirectory: true)
      let destination = root.appendingPathComponent("helper-work", isDirectory: true)
      try FileManager.default.createDirectory(
        at: source, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      try FileManager.default.createDirectory(
        at: destination, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])

      let engineData = Data("engine-a".utf8)
      let metadataData = Data("metadata".utf8)
      let payloadData = Data("payload-a".utf8)
      let restoreImage = Data("signed decoder".utf8)
      let engineDigest = Self.sha256(engineData)
      let metadataDigest = Self.sha256(metadataData)
      let payloadDigest = Self.sha256(payloadData)
      let restoreDigest = Self.sha256(restoreImage)
      try writePrivate(engineData, to: source.appendingPathComponent("engine.tar.gz"))
      try writePrivate(metadataData, to: source.appendingPathComponent("installer-data.json"))
      try writePrivate(payloadData, to: source.appendingPathComponent("omarchy.img.zst"))
      try writePrivate(
        restoreImage, to: source.appendingPathComponent(RestoreImageHelper.fileName))

      let built = makeValidJournal(
        candidateKind: "resize",
        sourceIdentifier: "disk0s2",
        candidateOffset: Self.macOSOffset,
        candidateLength: Self.macOSSize,
        planOffset: Self.resizeOffset,
        planLength: Self.resizeLength,
        engineDigest: engineDigest,
        metadataDigest: metadataDigest,
        payloadDigest: payloadDigest
      )
      let bindingDigest = Self.sha256(Data("binding-\(UUID().uuidString)".utf8))
      let bindingHex = String(bindingDigest.dropFirst("sha256:".count))

      let manifestObj: [String: Any] = [
        "format": 1,
        "binding_digest": bindingDigest,
        "request_file": "request.json",
        "identity_file": "identity.json",
        "engine": [
          "file_name": "engine.tar.gz",
          "digest": engineDigest,
          "size_bytes": engineData.count,
        ],
        "metadata": [
          "file_name": "installer-data.json",
          "digest": metadataDigest,
          "size_bytes": metadataData.count,
        ],
        "payload": [
          "file_name": "omarchy.img.zst",
          "digest": payloadDigest,
          "size_bytes": payloadData.count,
        ],
        "restore_image": [
          "file_name": RestoreImageHelper.fileName,
          "digest": restoreDigest,
          "size_bytes": restoreImage.count,
        ],
      ]
      let requestObj: [String: Any] = [
        "format": 1,
        "operation": "install",
        "plan_digest": built.planDigest,
        "device_identifier": Self.deviceIdentifier,
        "store_identifier": Self.storeIdentifier,
        "layout_digest": built.layoutDigest,
        "candidate_kind": "resize",
        "source_identifier": "disk0s2",
        "offset_bytes": Self.resizeOffset,
        "length_bytes": Self.resizeLength,
        "engine_version": built.engineVersion,
        "required_human_steps": built.requiredHumanSteps,
      ]
      let identityObj: [String: Any] = [
        "format": 1,
        "binding_digest": bindingDigest,
        "trust_root_fingerprint": Self.sha256(Data("root".utf8)),
        "catalog_sequence": 40,
        "catalog_payload_digest": Self.sha256(Data("catalog".utf8)),
        "plan_digest": built.planDigest,
        "engine_digest": engineDigest,
        "metadata_digest": metadataDigest,
        "payload_digest": payloadDigest,
      ]
      try writePrivate(
        try JSONSerialization.data(withJSONObject: manifestObj, options: [.sortedKeys]),
        to: source.appendingPathComponent("manifest.json")
      )
      try writePrivate(
        try JSONSerialization.data(withJSONObject: requestObj, options: [.sortedKeys]),
        to: source.appendingPathComponent("request.json")
      )
      try writePrivate(
        try JSONSerialization.data(withJSONObject: identityObj, options: [.sortedKeys]),
        to: source.appendingPathComponent("identity.json")
      )

      var completedLines = built.data.split(separator: 0x0A).dropLast().map {
        String(decoding: $0, as: UTF8.self)
      }
      completedLines.append(
        Self.jsonLine([
          "schema_version": 1,
          "sequence": 4,
          "type": "completion",
          "payload": [
            "plan_digest": built.planDigest,
            "outcome": "awaiting_recovery",
          ],
        ]))
      let transcript = Data((completedLines.joined(separator: "\n") + "\n").utf8)
      return SubmitFixture(
        root: root,
        destination: destination,
        stagedPackage: source,
        uncommittedJournal: built.data,
        transcript: transcript,
        bindingHex: bindingHex,
        planDigest: built.planDigest,
        deviceIdentifier: Self.deviceIdentifier,
        storeIdentifier: Self.storeIdentifier
      )
    }

    private func openDirectory(_ url: URL) throws -> FileHandle {
      let descriptor = Darwin.open(
        url.path,
        O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW
      )
      guard descriptor >= 0 else { throw CocoaError(.fileReadUnknown) }
      return FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
    }

    private func writePrivate(_ data: Data, to url: URL) throws {
      try data.write(to: url, options: .withoutOverwriting)
      try FileManager.default.setAttributes([.posixPermissions: 0o400], ofItemAtPath: url.path)
    }

    private static func sha256(_ data: Data) -> String {
      SHA256Digest(hashing: data).rawValue
    }

    private static func lengthPrefixedDigest(_ fields: [String], prefix: String) -> String {
      let canonical = fields.map { "\($0.utf8.count):\($0)" }.joined(separator: "|")
      let hex = SHA256Digest(hashing: Data(canonical.utf8)).hexadecimal
      return prefix + hex
    }

    private static func jsonLine(_ object: [String: Any]) -> String {
      let data = try! JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
      return String(decoding: data, as: UTF8.self)
    }
  }

  private final class ReconcilerTestDisks: RemovalDiskOperating, @unchecked Sendable {
    private let lock = NSLock()
    private var activeResizeSequence: [Bool]
    private var activeResizeIndex = 0
    private let snapshotValue: RemovalSnapshot?
    private let tightNotchState: InterruptedTightNotchMatchState
    private let safetyProbe: (any RemovalHostSafetyProbing)?

    init(
      activeResizeSequence: [Bool] = [false],
      snapshotValue: RemovalSnapshot?,
      tightNotchState: InterruptedTightNotchMatchState = .absent,
      safetyProbe: (any RemovalHostSafetyProbing)? = nil
    ) {
      self.activeResizeSequence = activeResizeSequence
      self.snapshotValue = snapshotValue
      self.tightNotchState = tightNotchState
      self.safetyProbe = safetyProbe
    }

    func hasActiveResizeProcess() -> Bool {
      lock.withLock {
        guard !activeResizeSequence.isEmpty else { return false }
        let idx = min(activeResizeIndex, activeResizeSequence.count - 1)
        activeResizeIndex += 1
        return activeResizeSequence[idx]
      }
    }

    func hasActiveAPFSPreparationProcess() -> Bool {
      if let safetyProbe {
        return safetyProbe.hasActiveAPFSPreparationProcess()
      }
      return hasActiveResizeProcess()
    }

    func interruptedTightNotchState(
      macOS: RemovalPartition,
      target: UInt64,
      in snapshot: RemovalSnapshot
    ) -> InterruptedTightNotchMatchState {
      if let safetyProbe {
        return safetyProbe.interruptedTightNotchState(
          macOS: macOS,
          target: target,
          in: snapshot
        )
      }
      return tightNotchState
    }

    func snapshot() throws -> RemovalSnapshot {
      guard let snapshotValue else {
        throw RemovalFailure(message: "snapshot unavailable")
      }
      return snapshotValue
    }

    func evidence(for installation: RemovalInstallation, disk: String) throws -> RemovalEvidence {
      _ = (installation, disk)
      throw RemovalFailure(message: "unused")
    }

    func startup(_ snapshot: RemovalSnapshot) throws -> RemovalStartup {
      _ = snapshot
      return .macOS
    }

    func setMacOSStartup(
      _ snapshot: RemovalSnapshot, nextOnly: Bool, authorization: MachineOwnerAuthorization
    ) throws {
      _ = (snapshot, nextOnly, authorization)
      throw RemovalFailure(message: "unused")
    }

    func growLimit(_ macOS: RemovalPartition, disk: String) throws -> UInt64 {
      _ = (macOS, disk)
      throw RemovalFailure(message: "unused")
    }

    func deleteContainer(_ stub: RemovalPartition, disk: String) throws {
      _ = (stub, disk)
      throw RemovalFailure(message: "unused")
    }

    func erasePartition(_ partition: RemovalPartition, disk: String) throws {
      _ = (partition, disk)
      throw RemovalFailure(message: "unused")
    }

    func growContainer(
      _ macOS: RemovalPartition, expectedContainerUUID: String, expectedCeiling: UInt64?,
      disk: String
    ) throws {
      _ = (macOS, expectedContainerUUID, expectedCeiling, disk)
      throw RemovalFailure(message: "unused")
    }
  }

  private struct ReconcilerAcceptingCredentials: MachineOwnerCredentialValidating {
    func validate(_ authorization: MachineOwnerAuthorization) throws {
      _ = authorization
    }
  }

  private struct SubmitCheckExecutor: ImportedEngineHandoffExecuting {
    let onExecute: @Sendable () async throws -> Data

    func execute(
      _ package: ImportedEngineHandoffPackage,
      authorization: MachineOwnerAuthorization,
      operation: EngineHandoffOperation
    ) async throws -> Data {
      _ = (package, authorization, operation)
      return try await onExecute()
    }
  }

  private final class LockedFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var _value = false

    var value: Bool { lock.withLock { _value } }
    func set(_ newValue: Bool) { lock.withLock { _value = newValue } }
  }
#endif
