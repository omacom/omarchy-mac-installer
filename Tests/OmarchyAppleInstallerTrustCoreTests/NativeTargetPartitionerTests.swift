#if os(macOS)
  import Foundation
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  final class NativeTargetPartitionerTests: XCTestCase {
    private let planDigest = String(repeating: "b", count: 64)
    private let diskSize: UInt64 = 500_000_000_000
    private let iscOffset: UInt64 = 24_576
    private let iscSize: UInt64 = 524_288_000
    private let macOSOffset: UInt64 = 524_312_576
    private let macOSSize: UInt64 = 490_000_000_000
    private let recoveryOffset: UInt64 = 494_000_000_000
    private let recoverySize: UInt64 = 5_368_709_120
    private let stubSize: UInt64 = 2_500_000_000

    func testAlignmentAndDefaultLayoutMatchInstallerMetadataContract() throws {
      XCTAssertEqual(try NativeTargetPartitioner.alignUpTo1MiB(1), 1_048_576)
      XCTAssertEqual(try NativeTargetPartitioner.alignUpTo1MiB(1_048_576), 1_048_576)
      XCTAssertEqual(try NativeTargetPartitioner.alignUpTo1MiB(524_288_000), 524_288_000)
      XCTAssertEqual(try NativeTargetPartitioner.alignUpTo1MiB(2_147_483_648), 2_147_483_648)
      XCTAssertEqual(try NativeTargetPartitioner.alignUpTo1MiB(500_000_000), 500_170_752)
      XCTAssertThrowsError(try NativeTargetPartitioner.alignUpTo1MiB(0))
      XCTAssertThrowsError(try NativeTargetPartitioner.alignUpTo1MiB(UInt64.max))

      // Exact parity with Engine/installer_data.json
      let metadataURL = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .appendingPathComponent("Engine/installer_data.json")
      let metadataBytes = try Data(contentsOf: metadataURL)
      let parsed = try OSPartitionSpec.fromInstallerMetadata(metadataBytes)
      XCTAssertEqual(parsed.osName, "Omarchy")
      XCTAssertEqual(parsed.partitions, OSPartitionSpec.omarchyDefaultLayout())
      XCTAssertEqual(parsed.partitions[0].sizeBytes, 524_288_000)
      XCTAssertEqual(parsed.partitions[0].format, .fat32(volumeID: "0x4f4d5801"))
      XCTAssertEqual(parsed.partitions[1].sizeBytes, 2_147_483_648)
      XCTAssertEqual(parsed.partitions[2].sizeBytes, 34_359_738_368)
      XCTAssertTrue(parsed.partitions[2].expand)

      // parsePartitionSize parity with .28/util.py:26-38
      XCTAssertEqual(try OSPartitionSpec.parsePartitionSize("524288000B"), 524_288_000)
      XCTAssertEqual(try OSPartitionSpec.parsePartitionSize("500MiB"), 524_288_000)
      XCTAssertEqual(try OSPartitionSpec.parsePartitionSize("500MB"), 500_000_000)
      XCTAssertEqual(try OSPartitionSpec.parsePartitionSize("2GiB"), 2_147_483_648)
      XCTAssertThrowsError(try OSPartitionSpec.parsePartitionSize(""))
      XCTAssertThrowsError(try OSPartitionSpec.parsePartitionSize("0B"))

      let plan = TargetPartitionPlan(
        planDigest: planDigest,
        storeIdentifier: "disk0",
        candidateKind: .free(afterIdentifier: "disk0s2"),
        offsetBytes: macOSOffset + 400_000_000_000,
        lengthBytes: 100_000_000_000,
        stubSizeBytes: stubSize,
        osName: "Omarchy"
      )
      let allocations = try NativeTargetPartitioner.computeOSPartitionAllocations(for: plan)
      XCTAssertEqual(allocations.count, 3)
      XCTAssertEqual(allocations[0].spec.role, .efi)
      XCTAssertEqual(allocations[0].allocatedSizeBytes, 524_288_000)
      XCTAssertEqual(allocations[0].fatVolumeLabel, "EFI - Omarc")
      XCTAssertEqual(allocations[1].spec.role, .boot)
      XCTAssertEqual(allocations[1].allocatedSizeBytes, 2_147_483_648)
      XCTAssertNil(allocations[1].fatVolumeLabel)
      XCTAssertEqual(allocations[2].spec.role, .root)
      // Total of EFI + Boot + Root equals plan.lengthBytes - stubSizeBytes exactly.
      let totalOS = allocations.reduce(UInt64(0)) { $0 + $1.allocatedSizeBytes }
      XCTAssertEqual(totalOS, plan.lengthBytes - plan.stubSizeBytes)
    }

    func testFAT32LabelCleaningAndCommandBuildersValidateArguments() throws {
      XCTAssertEqual(
        try TargetPartitionCommandBuilder.cleanedFAT32VolumeLabel(
          partitionName: "EFI",
          osName: "Omarchy"
        ),
        "EFI - Omarc"
      )
      XCTAssertEqual(
        try TargetPartitionCommandBuilder.cleanedFAT32VolumeLabel(
          partitionName: "EFI",
          osName: "Om*r?c/h:y"
        ),
        "EFI - Omrch"
      )
      XCTAssertEqual(
        try TargetPartitionCommandBuilder.resizeContainerArguments(
          partitionIdentifier: "disk0s2",
          newSizeBytes: 390_000_000_000
        ),
        ["apfs", "resizeContainer", "disk0s2", "390000000000"]
      )
      XCTAssertEqual(
        try TargetPartitionCommandBuilder.addPartitionArguments(
          afterIdentifier: "disk0s4",
          filesystem: "%EFI%",
          label: "%noformat%",
          sizeBytes: 524_288_000
        ),
        ["addPartition", "disk0s4", "%EFI%", "%noformat%", "524288000"]
      )
      // Accepts both 0x-prefixed (installer_data.json) and raw 8-hex volume IDs
      XCTAssertEqual(
        try TargetPartitionCommandBuilder.formatFAT32Arguments(
          partitionIdentifier: "disk0s5",
          volumeLabel: "EFI - Omarc",
          volumeID: "0x4f4d5801"
        ),
        ["-F", "32", "-v", "EFI - Omarc", "-I", "0x4f4d5801", "/dev/rdisk0s5"]
      )
      XCTAssertEqual(
        try TargetPartitionCommandBuilder.formatFAT32Arguments(
          partitionIdentifier: "disk0s5",
          volumeLabel: "EFI - Omarc",
          volumeID: "1234ABCD"
        ),
        ["-F", "32", "-v", "EFI - Omarc", "-I", "1234ABCD", "/dev/rdisk0s5"]
      )
      // Rejects trailing newline / malformed volume ID / overlong label
      XCTAssertThrowsError(
        try TargetPartitionCommandBuilder.formatFAT32Arguments(
          partitionIdentifier: "disk0s5",
          volumeLabel: "EFI - Omarc",
          volumeID: "0x4f4d5801\n"
        )
      )
      XCTAssertThrowsError(
        try TargetPartitionCommandBuilder.formatFAT32Arguments(
          partitionIdentifier: "disk0s5",
          volumeLabel: "TOO_LONG_LABEL",
          volumeID: nil
        )
      )
    }

    func
      testResizeCandidateExecutesBracketedChecksCreatesAllFourPartitionsAndRecordsRemovalReceipt()
      throws
    {
      let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("partitioner-resize-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: tempDir) }

      let installLength: UInt64 = 100_000_000_000
      let targetOffset = macOSOffset + macOSSize - installLength
      let expectedNewMacOSSize = macOSSize - installLength

      let bootDigest = SHA256Digest(hashing: Data("boot.img".utf8))
      let rootDigest = SHA256Digest(hashing: Data("root.img".utf8))
      let plan = TargetPartitionPlan(
        planDigest: planDigest,
        storeIdentifier: "disk0",
        candidateKind: .resize(
          sourceIdentifier: "disk0s2",
          minimumContainerBytes: 300_000_000_000
        ),
        offsetBytes: targetOffset,
        lengthBytes: installLength,
        stubSizeBytes: stubSize,
        osName: "Omarchy",
        osPartitions: OSPartitionSpec.omarchyDefaultLayout(
          expectedBootSHA256: bootDigest,
          expectedRootSHA256: rootDigest
        )
      )

      let runner = makeBaseResizeRunner(
        ceiling: macOSSize,
        limits: APFSResizeLimits(
          minimumPreferredSizeBytes: 250_000_000_000,
          minimumNoGuardSizeBytes: 260_000_000_000,
          currentSizeBytes: macOSSize,
          containerCurrentSizeBytes: macOSSize
        )
      )

      let partitioner = NativeTargetPartitioner(runner: runner)
      let snapshot = try partitioner.preflight(plan: plan)
      let preparedStub = try partitioner.prepareTarget(
        plan: plan,
        preflightSnapshot: snapshot,
        betweenChecks: { runner.recordCustomEvent("betweenChecks") }
      )
      XCTAssertEqual(preparedStub.partition.identifier, "disk0s4")
      XCTAssertEqual(preparedStub.partition.contentType, "Apple_APFS")
      XCTAssertEqual(preparedStub.partition.offsetBytes, targetOffset)
      XCTAssertEqual(preparedStub.partition.sizeBytes, stubSize)

      let removalReceiptURL = tempDir.appendingPathComponent("journal.partitions.receipt")
      let extendedReceiptURL = tempDir.appendingPathComponent("prewrite.extended.json")
      let layout = try partitioner.createOSPartitionsAndRecordReceipt(
        plan: plan,
        preparedStub: preparedStub,
        removalPartitionsReceiptURL: removalReceiptURL,
        extendedReceiptURL: extendedReceiptURL
      )

      XCTAssertEqual(
        layout.allPartitions.map(\.identifier), ["disk0s4", "disk0s5", "disk0s6", "disk0s7"])
      XCTAssertEqual(layout.efi.contentType, "EFI")
      XCTAssertEqual(layout.boot.contentType, "Linux Filesystem")
      XCTAssertEqual(layout.root.contentType, "Linux Filesystem")

      let rawRemainingRoot = installLength - stubSize - 524_288_000 - 2_147_483_648
      let expectedRootSize =
        (rawRemainingRoot / NativeRawPartitionWriter.blockAlignmentBytes)
        * NativeRawPartitionWriter.blockAlignmentBytes
      XCTAssertEqual(
        runner.commands,
        [
          "readLiveDiskState(disk0)",
          "readResizeLimits(disk0s2)",
          "betweenChecks",
          "readLiveDiskState(disk0)",
          "readResizeLimits(disk0s2)",
          "resizeAPFSContainer(disk0s2,\(expectedNewMacOSSize))",
          "readLiveDiskState(disk0)",
          "addPartition(disk0s2,apfs,Omarchy,\(stubSize))",
          "readLiveDiskState(disk0)",
          "readLiveDiskState(disk0)",
          "addPartition(disk0s4,%EFI%,%noformat%,524288000)",
          "readLiveDiskState(disk0)",
          "formatFAT32(disk0s5,EFI - Omarc,0x4f4d5801)",
          "addPartition(disk0s5,%Linux%,%noformat%,2147483648)",
          "readLiveDiskState(disk0)",
          "addPartition(disk0s6,%Linux%,%noformat%,\(expectedRootSize))",
          "readLiveDiskState(disk0)",
        ]
      )

      // Mandatory default removal receipt parses directly through RemovalInterruptedInstall.parse!
      let removalBytes = try Data(contentsOf: removalReceiptURL)
      let targetDigest = SHA256Digest(hashing: preparedStub.targetEvidenceJSON).rawValue
      let transcriptLines = [
        #"{"schema_version":1,"sequence":1,"type":"inspection","payload":{"device_identifier":"apple,j314s","support":"supported"}}"#,
        #"{"schema_version":1,"sequence":2,"type":"inventory","payload":{}}"#,
        #"{"schema_version":1,"sequence":3,"type":"plan","payload":{"plan_digest":"\#(planDigest)","offset_bytes":\#(targetOffset),"length_bytes":\#(installLength),"engine_version":"0.7.15-omarchy.20261219.abcdef012345"}}"#,
        #"{"schema_version":1,"sequence":4,"type":"event","payload":{"plan_digest":"\#(planDigest)","name":"apfs_preparation_started"}}"#,
        #"{"schema_version":1,"sequence":5,"type":"checkpoint","payload":{"plan_digest":"\#(planDigest)","identifier":"apfs-target-prepared","phase":"apfs_preparation","evidence_digest":"\#(targetDigest)"}}"#,
        #"{"schema_version":1,"sequence":6,"type":"event","payload":{"plan_digest":"\#(planDigest)","name":"stub_and_esp_started"}}"#,
      ]
      let interrupted = try XCTUnwrap(
        RemovalInterruptedInstall.parse(
          transcript: Data((transcriptLines.joined(separator: "\n") + "\n").utf8),
          target: preparedStub.targetEvidenceJSON,
          receipt: removalBytes
        )
      )
      XCTAssertEqual(interrupted.partitions?.count, 4)
      XCTAssertEqual(interrupted.partitions?[0].uuid, layout.stub.uuid.uppercased())

      // Extended receipt carries expected SHA-256 digests cleanly.
      let loadedExtended = try PreWritePartitionReceipt.readExtended(from: extendedReceiptURL)
      XCTAssertEqual(loadedExtended, layout.receipt)
      XCTAssertEqual(loadedExtended.partitions[2].expectedSHA256, bootDigest)
      XCTAssertEqual(loadedExtended.partitions[3].expectedSHA256, rootDigest)
    }

    func testFreeSpaceCandidateSkipsResizeAndRejectsWrongPredecessor() throws {
      let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("partitioner-free-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: tempDir) }

      let shrunkMacOSSize: UInt64 = 390_000_000_000
      let freeOffset = macOSOffset + shrunkMacOSSize
      let freeLength: UInt64 = 100_000_000_000
      let runner = SimulatedDiskRunner(
        diskSize: diskSize,
        initialPartitions: [
          StoragePartition(
            identifier: "disk0s1",
            uuid: "00000001-0000-4000-8000-000000000001",
            contentType: "Apple_APFS_ISC",
            offsetBytes: iscOffset,
            sizeBytes: iscSize
          ),
          StoragePartition(
            identifier: "disk0s2",
            uuid: "00000002-0000-4000-8000-000000000002",
            contentType: "Apple_APFS",
            offsetBytes: macOSOffset,
            sizeBytes: shrunkMacOSSize
          ),
          StoragePartition(
            identifier: "disk0s3",
            uuid: "00000003-0000-4000-8000-000000000003",
            contentType: "Apple_APFS_Recovery",
            offsetBytes: recoveryOffset,
            sizeBytes: recoverySize
          ),
        ],
        containers: [
          StorageAPFSContainer(
            containerReference: "disk3",
            containerUUID: "AAAAAAAA-0000-4000-8000-000000000001",
            physicalStoreIdentifier: "disk0s2",
            physicalStoreUUID: "00000002-0000-4000-8000-000000000002",
            capacityCeilingBytes: shrunkMacOSSize,
            capacityFreeBytes: 200_000_000_000,
            volumes: []
          )
        ],
        resizeLimits: APFSResizeLimits(minimumPreferredSizeBytes: 200_000_000_000)
      )

      // Wrong predecessor identifier ("disk0s1" instead of "disk0s2") MUST fail closed!
      let wrongPredPlan = TargetPartitionPlan(
        planDigest: planDigest,
        storeIdentifier: "disk0",
        candidateKind: .free(afterIdentifier: "disk0s1"),
        offsetBytes: freeOffset,
        lengthBytes: freeLength,
        stubSizeBytes: stubSize
      )
      XCTAssertThrowsError(
        try NativeTargetPartitioner(runner: runner).preflight(plan: wrongPredPlan)
      ) {
        XCTAssertEqual(
          $0 as? TargetPartitioningError,
          .freeExtentMissingOrAmbiguous(offsetBytes: freeOffset, requiredLengthBytes: freeLength)
        )
      }

      // Exact predecessor succeeds without resizeContainer
      let plan = TargetPartitionPlan(
        planDigest: planDigest,
        storeIdentifier: "disk0",
        candidateKind: .free(afterIdentifier: "disk0s2"),
        offsetBytes: freeOffset,
        lengthBytes: freeLength,
        stubSizeBytes: stubSize
      )
      let partitioner = NativeTargetPartitioner(runner: runner)
      let snapshot = try partitioner.preflight(plan: plan)
      let stub = try partitioner.prepareTarget(plan: plan, preflightSnapshot: snapshot)
      let layout = try partitioner.createOSPartitionsAndRecordReceipt(
        plan: plan,
        preparedStub: stub,
        removalPartitionsReceiptURL: tempDir.appendingPathComponent("journal.partitions.receipt")
      )
      XCTAssertFalse(runner.commands.contains { $0.hasPrefix("resizeAPFSContainer") })
      XCTAssertEqual(layout.allPartitions.count, 4)
    }

    func testActualStubPlusFivePercentShrinksRootToStayInsideApprovedExtentAndDetectsLiveDrift()
      throws
    {
      let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("partitioner-stub5-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: tempDir) }

      let installLength: UInt64 = 100_000_000_000
      let targetOffset = macOSOffset + macOSSize - installLength
      let plan = TargetPartitionPlan(
        planDigest: planDigest,
        storeIdentifier: "disk0",
        candidateKind: .resize(
          sourceIdentifier: "disk0s2",
          minimumContainerBytes: 300_000_000_000
        ),
        offsetBytes: targetOffset,
        lengthBytes: installLength,
        stubSizeBytes: stubSize
      )

      // Simulate diskutil creating the stub 4% larger than requested (within +/-5% tolerance).
      let extraStubBytes: UInt64 = 100_000_000
      let runner = makeBaseResizeRunner(
        ceiling: macOSSize,
        limits: APFSResizeLimits(minimumPreferredSizeBytes: 250_000_000_000),
        stubSizeDeltaBytes: extraStubBytes
      )
      let partitioner = NativeTargetPartitioner(runner: runner)
      let snap = try partitioner.preflight(plan: plan)
      let stub = try partitioner.prepareTarget(plan: plan, preflightSnapshot: snap)
      XCTAssertEqual(stub.partition.sizeBytes, stubSize + extraStubBytes)

      let layout = try partitioner.createOSPartitionsAndRecordReceipt(
        plan: plan,
        preparedStub: stub,
        removalPartitionsReceiptURL: tempDir.appendingPathComponent("journal.partitions.receipt")
      )
      // Root MUST be sized from actual live stub size and aligned down to 4 KiB so endBytes <= planEnd!
      XCTAssertLessThanOrEqual(layout.root.endBytes, targetOffset + installLength)
      XCTAssertGreaterThan(
        layout.root.endBytes,
        targetOffset + installLength - NativeRawPartitionWriter.blockAlignmentBytes
      )

      // 1 MiB accepted gap on EFI MUST dynamically shrink Root so Root NEVER exceeds planEnd!
      let efiGapRunner = makeBaseResizeRunner(
        ceiling: macOSSize,
        limits: APFSResizeLimits(minimumPreferredSizeBytes: 250_000_000_000),
        osPartitionGapBytes: 1_048_576  // Exact 1 MiB accepted EFI gap
      )
      let efiGapPartitioner = NativeTargetPartitioner(runner: efiGapRunner)
      let efiGapSnap = try efiGapPartitioner.preflight(plan: plan)
      let efiGapStub = try efiGapPartitioner.prepareTarget(
        plan: plan, preflightSnapshot: efiGapSnap)
      let efiGapLayout = try efiGapPartitioner.createOSPartitionsAndRecordReceipt(
        plan: plan,
        preparedStub: efiGapStub,
        removalPartitionsReceiptURL: tempDir.appendingPathComponent("efi-gap.receipt")
      )
      XCTAssertEqual(efiGapLayout.efi.offsetBytes, efiGapStub.partition.endBytes + 1_048_576)
      XCTAssertLessThanOrEqual(efiGapLayout.root.endBytes, targetOffset + installLength)
      XCTAssertGreaterThan(
        efiGapLayout.root.endBytes,
        targetOffset + installLength - NativeRawPartitionWriter.blockAlignmentBytes
      )

      // Aliasing extendedReceiptURL with removalPartitionsReceiptURL (even case-varied) MUST refuse!
      let aliasReceipt = tempDir.appendingPathComponent("alias.receipt")
      let aliasUpper = tempDir.appendingPathComponent("ALIAS.RECEIPT")
      XCTAssertThrowsError(
        try efiGapPartitioner.createOSPartitionsAndRecordReceipt(
          plan: plan,
          preparedStub: efiGapStub,
          removalPartitionsReceiptURL: aliasReceipt,
          extendedReceiptURL: aliasUpper
        )
      ) { error in
        guard case .invalidPlan = error as? TargetPartitioningError else {
          return XCTFail("Expected invalidPlan for aliasing receipts, got \(error)")
        }
      }

      // Created Root falling 1 MiB below spec.sizeBytes (34,359,738,368 - 1,048,576) MUST fail
      // closed even when minimumImageBytes is nil!
      let exactMinimumLength: UInt64 =
        stubSize + 524_288_000 + 2_147_483_648 + 34_359_738_368
      let minPlan = TargetPartitionPlan(
        planDigest: planDigest,
        storeIdentifier: "disk0",
        candidateKind: .resize(
          sourceIdentifier: "disk0s2",
          minimumContainerBytes: 300_000_000_000
        ),
        offsetBytes: macOSOffset + macOSSize - exactMinimumLength,
        lengthBytes: exactMinimumLength,
        stubSizeBytes: stubSize
      )
      let shortfallRunner = makeBaseResizeRunner(
        ceiling: macOSSize,
        limits: APFSResizeLimits(minimumPreferredSizeBytes: 250_000_000_000),
        rootSizeShortfallBytes: 1_048_576
      )
      let shortfallPartitioner = NativeTargetPartitioner(runner: shortfallRunner)
      let shortfallSnap = try shortfallPartitioner.preflight(plan: minPlan)
      let shortfallStub = try shortfallPartitioner.prepareTarget(
        plan: minPlan, preflightSnapshot: shortfallSnap)
      XCTAssertThrowsError(
        try shortfallPartitioner.createOSPartitionsAndRecordReceipt(
          plan: minPlan,
          preparedStub: shortfallStub,
          removalPartitionsReceiptURL: tempDir.appendingPathComponent("shortfall.receipt")
        )
      ) { error in
        guard
          case .mutationFailedAfterStart(.addOSPartition("Root", _, _), _, _) = error
            as? TargetPartitioningError
        else {
          return XCTFail("Expected Root minimum-size verification failure, got \(error)")
        }
      }

      // Preflight MUST reject fixed-size Boot spec whose minimumImageBytes > sizeBytes!
      let oversizedBootPlan = TargetPartitionPlan(
        planDigest: planDigest,
        storeIdentifier: "disk0",
        candidateKind: .resize(
          sourceIdentifier: "disk0s2",
          minimumContainerBytes: 300_000_000_000
        ),
        offsetBytes: targetOffset,
        lengthBytes: installLength,
        stubSizeBytes: stubSize,
        osPartitions: OSPartitionSpec.omarchyDefaultLayout(
          minimumBootImageBytes: OSPartitionSpec.defaultBootSizeBytes + 4_096
        )
      )
      XCTAssertThrowsError(
        try NativeTargetPartitioner(
          runner: makeBaseResizeRunner(
            ceiling: macOSSize,
            limits: APFSResizeLimits(minimumPreferredSizeBytes: 250_000_000_000)
          )
        ).preflight(plan: oversizedBootPlan)
      ) { error in
        guard case .invalidPlan = error as? TargetPartitioningError else {
          return XCTFail("Expected invalidPlan for oversized boot image, got \(error)")
        }
      }

      // Live stub UUID drift between prepareTarget and createOSPartitionsAndRecordReceipt refuses!
      let driftRunner = makeBaseResizeRunner(
        ceiling: macOSSize,
        limits: APFSResizeLimits(minimumPreferredSizeBytes: 250_000_000_000)
      )
      let driftPartitioner = NativeTargetPartitioner(runner: driftRunner)
      let driftSnap = try driftPartitioner.preflight(plan: plan)
      let driftStub = try driftPartitioner.prepareTarget(plan: plan, preflightSnapshot: driftSnap)
      driftRunner.replacePartitionUUID(
        identifier: driftStub.partition.identifier,
        newUUID: "DEADBEEF-0000-4000-8000-000000000001"
      )
      XCTAssertThrowsError(
        try driftPartitioner.createOSPartitionsAndRecordReceipt(
          plan: plan,
          preparedStub: driftStub,
          removalPartitionsReceiptURL: tempDir.appendingPathComponent("drift.receipt")
        )
      ) { error in
        guard case .preparedStubVerificationFailed = error as? TargetPartitioningError else {
          return XCTFail("Expected preparedStubVerificationFailed, got \(error)")
        }
      }
      XCTAssertFalse(driftRunner.commands.contains { $0.hasPrefix("formatFAT32") })

      // Unexpected gap (> 1 MiB) on created OS partition fails BEFORE formatFAT32!
      let gapRunner = makeBaseResizeRunner(
        ceiling: macOSSize,
        limits: APFSResizeLimits(minimumPreferredSizeBytes: 250_000_000_000),
        osPartitionGapBytes: 4 * 1_048_576
      )
      let gapPartitioner = NativeTargetPartitioner(runner: gapRunner)
      let gapSnap = try gapPartitioner.preflight(plan: plan)
      let gapStub = try gapPartitioner.prepareTarget(plan: plan, preflightSnapshot: gapSnap)
      XCTAssertThrowsError(
        try gapPartitioner.createOSPartitionsAndRecordReceipt(
          plan: plan,
          preparedStub: gapStub,
          removalPartitionsReceiptURL: tempDir.appendingPathComponent("gap.receipt")
        )
      ) { error in
        guard
          case .mutationFailedAfterStart(.addOSPartition("EFI", _, _), _, _) = error
            as? TargetPartitioningError
        else {
          return XCTFail("Expected addOSPartition(EFI) verification failure, got \(error)")
        }
      }
      XCTAssertFalse(gapRunner.commands.contains { $0.hasPrefix("formatFAT32") })
    }

    func testLiveNoGuardMinimumTrappedContainerSnapshotValidationAndPrebootSemantics() throws {
      let installLength: UInt64 = 100_000_000_000
      let targetOffset = macOSOffset + macOSSize - installLength
      let plan = TargetPartitionPlan(
        planDigest: planDigest,
        storeIdentifier: "disk0",
        candidateKind: .resize(
          sourceIdentifier: "disk0s2",
          minimumContainerBytes: 300_000_000_000
        ),
        offsetBytes: targetOffset,
        lengthBytes: installLength,
        stubSizeBytes: stubSize
      )

      // 1. MinimumSizeNoGuard > MinimumSizePreferred blocks resize (requested 390 GB < NoGuard 410 GB)
      let noGuardRunner = makeBaseResizeRunner(
        ceiling: macOSSize,
        limits: APFSResizeLimits(
          minimumPreferredSizeBytes: 300_000_000_000,
          minimumNoGuardSizeBytes: 410_000_000_000,
          currentSizeBytes: macOSSize,
          containerCurrentSizeBytes: macOSSize
        )
      )
      XCTAssertThrowsError(try NativeTargetPartitioner(runner: noGuardRunner).preflight(plan: plan))
      {
        XCTAssertEqual(
          $0 as? TargetPartitioningError,
          .resizeWouldCrossLiveMinimum(
            requestedBytes: 390_000_000_000,
            minimumPreferredBytes: 300_000_000_000,
            minimumNoGuardBytes: 410_000_000_000
          )
        )
      }

      // 2. Trapped APFS container refuses before mutation
      let trappedRunner = makeBaseResizeRunner(
        ceiling: macOSSize - 10_000_000_000,
        limits: APFSResizeLimits(minimumPreferredSizeBytes: 250_000_000_000)
      )
      XCTAssertThrowsError(try NativeTargetPartitioner(runner: trappedRunner).preflight(plan: plan))
      {
        XCTAssertEqual(
          $0 as? TargetPartitioningError,
          .trappedAPFSContainer(
            partitionIdentifier: "disk0s2",
            ceilingBytes: macOSSize - 10_000_000_000,
            partitionSizeBytes: macOSSize
          )
        )
      }

      // 3. Unverified or mismatched snapshot rejected BEFORE calling betweenChecks
      let baseRunner = makeBaseResizeRunner(
        ceiling: macOSSize,
        limits: APFSResizeLimits(minimumPreferredSizeBytes: 250_000_000_000)
      )
      let basePartitioner = NativeTargetPartitioner(runner: baseRunner)
      let unverified = TargetPartitionSnapshot(
        planDigest: planDigest,
        state: try baseRunner.readLiveDiskState(storeIdentifier: "disk0"),
        verifiedByPreflight: false
      )
      var betweenChecksRan = false
      XCTAssertThrowsError(
        try basePartitioner.prepareTarget(
          plan: plan,
          preflightSnapshot: unverified,
          betweenChecks: { betweenChecksRan = true }
        )
      ) {
        XCTAssertEqual($0 as? TargetPartitioningError, .unverifiedPreflightSnapshot)
      }
      XCTAssertFalse(betweenChecksRan)

      // 4. PrebootMutationContext cleanAbort semantics (omarchy_asahi.py:2061-2074)
      let verifiedSnap = try basePartitioner.preflight(plan: plan)
      // Default .conservative has mayMutatePreboot == true -> cleanAbort == false!
      XCTAssertTrue(PrebootMutationContext.conservative.mayMutatePreboot)
      XCTAssertThrowsError(
        try basePartitioner.prepareTarget(
          plan: plan,
          preflightSnapshot: verifiedSnap,
          prebootContext: .conservative,
          betweenChecks: { throw SimulatedRunnerError.injected("owner check failed") }
        )
      ) { error in
        guard
          case .preMutationCheckFailed(.betweenChecks, _, let cleanAbort) = error
            as? TargetPartitioningError
        else {
          return XCTFail("Expected preMutationCheckFailed, got \(error)")
        }
        XCTAssertFalse(cleanAbort)
      }

      // Authenticated owner already in prebootAdminUsers on macOS -> mayMutatePreboot == false -> cleanAbort == true!
      let provenSafeContext = PrebootMutationContext(
        hasPrimaryOS: true,
        bootMode: "macOS",
        authenticatedOwner: "maralc",
        prebootAdminUsers: ["maralc"]
      )
      XCTAssertFalse(provenSafeContext.mayMutatePreboot)
      XCTAssertThrowsError(
        try basePartitioner.prepareTarget(
          plan: plan,
          preflightSnapshot: verifiedSnap,
          prebootContext: provenSafeContext,
          betweenChecks: { throw SimulatedRunnerError.injected("owner check failed") }
        )
      ) { error in
        guard
          case .preMutationCheckFailed(.betweenChecks, _, let cleanAbort) = error
            as? TargetPartitioningError
        else {
          return XCTFail("Expected preMutationCheckFailed, got \(error)")
        }
        XCTAssertTrue(cleanAbort)
      }

      // Missing primary OS refuses preflight fail-closed
      let noPrimaryOS = PrebootMutationContext(
        hasPrimaryOS: false, bootMode: nil, authenticatedOwner: nil, prebootAdminUsers: nil)
      XCTAssertThrowsError(
        try basePartitioner.preflight(plan: plan, prebootContext: noPrimaryOS)
      ) {
        XCTAssertEqual($0 as? TargetPartitioningError, .primaryOSUnavailable)
      }

      // 5. Geometry drift between preflight and mutation fails closed with zero mutating calls
      let driftRunner = makeBaseResizeRunner(
        ceiling: macOSSize,
        limits: APFSResizeLimits(minimumPreferredSizeBytes: 250_000_000_000)
      )
      let driftPartitioner = NativeTargetPartitioner(runner: driftRunner)
      let driftSnap = try driftPartitioner.preflight(plan: plan)
      XCTAssertThrowsError(
        try driftPartitioner.prepareTarget(
          plan: plan,
          preflightSnapshot: driftSnap,
          betweenChecks: { driftRunner.shrinkCeilingExternally(by: 4096) }
        )
      ) {
        XCTAssertEqual($0 as? TargetPartitioningError, .geometryDriftBeforeMutation)
      }
      XCTAssertFalse(driftRunner.commands.contains { $0.hasPrefix("resizeAPFSContainer") })
      XCTAssertFalse(driftRunner.commands.contains { $0.hasPrefix("addPartition") })
    }

    func testPostStartFailuresWrapInMutationFailedAfterStartAndWriteNoReceipt() throws {
      let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("partitioner-fail-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: tempDir) }

      let installLength: UInt64 = 100_000_000_000
      let targetOffset = macOSOffset + macOSSize - installLength
      let plan = TargetPartitionPlan(
        planDigest: planDigest,
        storeIdentifier: "disk0",
        candidateKind: .resize(
          sourceIdentifier: "disk0s2",
          minimumContainerBytes: 300_000_000_000
        ),
        offsetBytes: targetOffset,
        lengthBytes: installLength,
        stubSizeBytes: stubSize
      )

      // 1. Pre-mutation readLiveDiskState failure after betweenChecks classifies uniformly
      //    under TargetPartitioningError.preMutationCheckFailed!
      let preMutFailRunner = makeBaseResizeRunner(
        ceiling: macOSSize,
        limits: APFSResizeLimits(minimumPreferredSizeBytes: 250_000_000_000),
        failOnReadLiveDiskStateCall: 2  // 1=preflight, 2=prepareTarget post-betweenChecks
      )
      let preMutPartitioner = NativeTargetPartitioner(runner: preMutFailRunner)
      let preMutSnap = try preMutPartitioner.preflight(plan: plan)
      XCTAssertThrowsError(
        try preMutPartitioner.prepareTarget(plan: plan, preflightSnapshot: preMutSnap)
      ) { error in
        guard
          case .preMutationCheckFailed(.preflight, _, _) = error as? TargetPartitioningError
        else {
          return XCTFail("Expected preMutationCheckFailed(.preflight), got \(error)")
        }
      }

      // 2. Failure reading live disk state AFTER addPartition(stub) wraps in .mutationFailedAfterStart(.verifyCreatedStub)
      let postStubFailRunner = makeBaseResizeRunner(
        ceiling: macOSSize,
        limits: APFSResizeLimits(minimumPreferredSizeBytes: 250_000_000_000),
        failOnReadLiveDiskStateCall: 4  // 1=preflight, 2=prepare, 3=post-resize, 4=post-stub
      )
      let postStubPartitioner = NativeTargetPartitioner(runner: postStubFailRunner)
      let snap1 = try postStubPartitioner.preflight(plan: plan)
      XCTAssertThrowsError(
        try postStubPartitioner.prepareTarget(plan: plan, preflightSnapshot: snap1)
      ) { error in
        guard
          case .mutationFailedAfterStart(.verifyCreatedStub, _, _) = error
            as? TargetPartitioningError
        else {
          return XCTFail("Expected mutationFailedAfterStart(.verifyCreatedStub), got \(error)")
        }
      }

      // 2. Partial failure during Boot addPartition reports [stub, efi] and writes NO receipt
      let failRunner = makeBaseResizeRunner(
        ceiling: macOSSize,
        limits: APFSResizeLimits(minimumPreferredSizeBytes: 250_000_000_000),
        failOnAddPartitionCall: 3  // 1=stub, 2=EFI, 3=Boot (fails!)
      )
      let failPartitioner = NativeTargetPartitioner(runner: failRunner)
      let snap2 = try failPartitioner.preflight(plan: plan)
      let stub = try failPartitioner.prepareTarget(plan: plan, preflightSnapshot: snap2)
      let receiptURL = tempDir.appendingPathComponent("should-not-exist.receipt")
      XCTAssertThrowsError(
        try failPartitioner.createOSPartitionsAndRecordReceipt(
          plan: plan,
          preparedStub: stub,
          removalPartitionsReceiptURL: receiptURL
        )
      ) { error in
        guard
          case .mutationFailedAfterStart(
            .addOSPartition(let name, _, _), _, let createdSoFar
          ) = error as? TargetPartitioningError
        else {
          return XCTFail("Expected mutationFailedAfterStart, got \(error)")
        }
        XCTAssertEqual(name, "Boot")
        XCTAssertEqual(createdSoFar.map(\.identifier), ["disk0s4", "disk0s5"])
      }
      XCTAssertFalse(FileManager.default.fileExists(atPath: receiptURL.path))
    }

    func testLiveTargetPartitionCommandRunnerCaptures69606AcrossOutputFormats() throws {
      let cases: [(name: String, stderr: String, stdout: String, expectedLine: String)] = [
        (
          "single-line stderr",
          "Error: -69606: A problem occurred while resizing APFS Container structures\n",
          "Started APFS operation\n",
          "Error: -69606: A problem occurred while resizing APFS Container structures"
        ),
        (
          "multiline stderr with trailing underlying error",
          "Error: -69606: A problem occurred while resizing APFS Container structures\nUnderlying error: 35\n",
          "",
          "Error: -69606: A problem occurred while resizing APFS Container structures"
        ),
        (
          "stdout-routed -69606",
          "",
          "Started APFS operation\nAligning shrink delta\nError: -69606: A problem occurred while resizing APFS Container structures\n",
          "Error: -69606: A problem occurred while resizing APFS Container structures"
        ),
        (
          "localized stderr",
          "Erreur : -69606 : Un probleme est survenu lors du redimensionnement\n",
          "",
          "Erreur : -69606 : Un probleme est survenu lors du redimensionnement"
        ),
      ]

      for tc in cases {
        let runner = LiveTargetPartitionCommandRunner(
          runProcess: { executable, arguments, _, _, _ in
            XCTAssertEqual(executable, "/usr/sbin/diskutil")
            XCTAssertEqual(arguments, ["apfs", "resizeContainer", "disk0s2", "238385451008"])
            return BoundedProcessResult(
              stdout: Data(tc.stdout.utf8),
              stderr: Data(tc.stderr.utf8),
              exitedNormally: true,
              terminationStatus: 1
            )
          }
        )
        XCTAssertThrowsError(
          try runner.resizeAPFSContainer(
            partitionIdentifier: "disk0s2",
            newSizeBytes: 238_385_451_008
          ),
          tc.name
        ) { error in
          XCTAssertEqual(
            error as? NativeStage1LiveAdapterError,
            .commandFailed(
              command: "diskutil apfs resizeContainer",
              detail: tc.expectedLine
            ),
            tc.name
          )
        }
      }

      // Non-69606 diskutil error preserves BoundedProcessError.nonZeroExit behavior.
      let otherRunner = LiveTargetPartitionCommandRunner(
        runProcess: { _, _, _, _, _ in
          BoundedProcessResult(
            stdout: Data(),
            stderr: Data("Error: -69716: Storage system verify or repair failed\n".utf8),
            exitedNormally: true,
            terminationStatus: 1
          )
        }
      )
      XCTAssertThrowsError(
        try otherRunner.resizeAPFSContainer(
          partitionIdentifier: "disk0s2",
          newSizeBytes: 238_385_451_008
        )
      ) { error in
        XCTAssertEqual(
          error as? BoundedProcessError,
          .nonZeroExit(
            status: 1,
            stderrLastLine: "Error: -69716: Storage system verify or repair failed"
          )
        )
      }

      // Exit status 0 succeeds cleanly.
      let okRunner = LiveTargetPartitionCommandRunner(
        runProcess: { _, _, _, _, _ in
          BoundedProcessResult(
            stdout: Data("Finished APFS operation\n".utf8),
            stderr: Data(),
            exitedNormally: true,
            terminationStatus: 0
          )
        }
      )
      XCTAssertNoThrow(
        try okRunner.resizeAPFSContainer(
          partitionIdentifier: "disk0s2",
          newSizeBytes: 344_384_950_272
        )
      )
    }

    private func makeBaseResizeRunner(
      ceiling: UInt64,
      limits: APFSResizeLimits,
      failOnAddPartitionCall: Int? = nil,
      failOnReadLiveDiskStateCall: Int? = nil,
      stubSizeDeltaBytes: UInt64 = 0,
      osPartitionGapBytes: UInt64 = 0,
      rootSizeShortfallBytes: UInt64 = 0
    ) -> SimulatedDiskRunner {
      SimulatedDiskRunner(
        diskSize: diskSize,
        initialPartitions: [
          StoragePartition(
            identifier: "disk0s1",
            uuid: "00000001-0000-4000-8000-000000000001",
            contentType: "Apple_APFS_ISC",
            offsetBytes: iscOffset,
            sizeBytes: iscSize
          ),
          StoragePartition(
            identifier: "disk0s2",
            uuid: "00000002-0000-4000-8000-000000000002",
            contentType: "Apple_APFS",
            offsetBytes: macOSOffset,
            sizeBytes: macOSSize
          ),
          StoragePartition(
            identifier: "disk0s3",
            uuid: "00000003-0000-4000-8000-000000000003",
            contentType: "Apple_APFS_Recovery",
            offsetBytes: recoveryOffset,
            sizeBytes: recoverySize
          ),
        ],
        containers: [
          StorageAPFSContainer(
            containerReference: "disk3",
            containerUUID: "AAAAAAAA-0000-4000-8000-000000000001",
            physicalStoreIdentifier: "disk0s2",
            physicalStoreUUID: "00000002-0000-4000-8000-000000000002",
            capacityCeilingBytes: ceiling,
            capacityFreeBytes: 300_000_000_000,
            volumes: []
          )
        ],
        resizeLimits: limits,
        failOnAddPartitionCall: failOnAddPartitionCall,
        failOnReadLiveDiskStateCall: failOnReadLiveDiskStateCall,
        stubSizeDeltaBytes: stubSizeDeltaBytes,
        osPartitionGapBytes: osPartitionGapBytes,
        rootSizeShortfallBytes: rootSizeShortfallBytes
      )
    }
  }

  private enum SimulatedRunnerError: Error {
    case injected(String)
  }

  private final class SimulatedDiskRunner: TargetPartitionCommandRunning, @unchecked Sendable {
    private let diskSize: UInt64
    private var partitions: [StoragePartition]
    private var containers: [StorageAPFSContainer]
    private var resizeLimits: APFSResizeLimits
    private let failOnAddPartitionCall: Int?
    private let failOnReadLiveDiskStateCall: Int?
    private let stubSizeDeltaBytes: UInt64
    private let osPartitionGapBytes: UInt64
    private let rootSizeShortfallBytes: UInt64
    private var addPartitionCallCount = 0
    private var readLiveDiskStateCallCount = 0
    private var nextSliceNumber = 4
    private(set) var commands = [String]()

    init(
      diskSize: UInt64,
      initialPartitions: [StoragePartition],
      containers: [StorageAPFSContainer],
      resizeLimits: APFSResizeLimits,
      failOnAddPartitionCall: Int? = nil,
      failOnReadLiveDiskStateCall: Int? = nil,
      stubSizeDeltaBytes: UInt64 = 0,
      osPartitionGapBytes: UInt64 = 0,
      rootSizeShortfallBytes: UInt64 = 0
    ) {
      self.diskSize = diskSize
      self.partitions = initialPartitions
      self.containers = containers
      self.resizeLimits = resizeLimits
      self.failOnAddPartitionCall = failOnAddPartitionCall
      self.failOnReadLiveDiskStateCall = failOnReadLiveDiskStateCall
      self.stubSizeDeltaBytes = stubSizeDeltaBytes
      self.osPartitionGapBytes = osPartitionGapBytes
      self.rootSizeShortfallBytes = rootSizeShortfallBytes
    }

    func recordCustomEvent(_ event: String) {
      commands.append(event)
    }

    func shrinkCeilingExternally(by delta: UInt64) {
      containers = containers.map { c in
        StorageAPFSContainer(
          containerReference: c.containerReference,
          containerUUID: c.containerUUID,
          physicalStoreIdentifier: c.physicalStoreIdentifier,
          physicalStoreUUID: c.physicalStoreUUID,
          capacityCeilingBytes: c.capacityCeilingBytes - delta,
          capacityFreeBytes: c.capacityFreeBytes,
          volumes: c.volumes
        )
      }
    }

    func replacePartitionUUID(identifier: String, newUUID: String) {
      partitions = partitions.map { p in
        guard p.identifier == identifier else { return p }
        return StoragePartition(
          identifier: p.identifier,
          uuid: newUUID,
          contentType: p.contentType,
          offsetBytes: p.offsetBytes,
          sizeBytes: p.sizeBytes,
          volumeName: p.volumeName
        )
      }
    }

    func readLiveDiskState(storeIdentifier: String) throws -> LiveTargetDiskState {
      commands.append("readLiveDiskState(\(storeIdentifier))")
      readLiveDiskStateCallCount += 1
      if failOnReadLiveDiskStateCall == readLiveDiskStateCallCount {
        throw SimulatedRunnerError.injected("diskutil list failed")
      }
      return LiveTargetDiskState(
        storeIdentifier: storeIdentifier,
        diskSizeBytes: diskSize,
        partitions: partitions,
        containers: containers
      )
    }

    func readResizeLimits(partitionIdentifier: String) throws -> APFSResizeLimits {
      commands.append("readResizeLimits(\(partitionIdentifier))")
      return resizeLimits
    }

    func resizeAPFSContainer(partitionIdentifier: String, newSizeBytes: UInt64) throws {
      commands.append("resizeAPFSContainer(\(partitionIdentifier),\(newSizeBytes))")
      guard let index = partitions.firstIndex(where: { $0.identifier == partitionIdentifier })
      else {
        throw SimulatedRunnerError.injected("missing source")
      }
      let old = partitions[index]
      partitions[index] = StoragePartition(
        identifier: old.identifier,
        uuid: old.uuid,
        contentType: old.contentType,
        offsetBytes: old.offsetBytes,
        sizeBytes: newSizeBytes,
        volumeName: old.volumeName
      )
      containers = containers.map { c in
        guard c.physicalStoreIdentifier == partitionIdentifier else { return c }
        return StorageAPFSContainer(
          containerReference: c.containerReference,
          containerUUID: c.containerUUID,
          physicalStoreIdentifier: c.physicalStoreIdentifier,
          physicalStoreUUID: c.physicalStoreUUID,
          capacityCeilingBytes: newSizeBytes,
          capacityFreeBytes: c.capacityFreeBytes,
          volumes: c.volumes
        )
      }
    }

    func addPartition(
      afterIdentifier: String,
      filesystem: String,
      label: String,
      sizeBytes: UInt64
    ) throws {
      commands.append("addPartition(\(afterIdentifier),\(filesystem),\(label),\(sizeBytes))")
      addPartitionCallCount += 1
      if failOnAddPartitionCall == addPartitionCallCount {
        throw SimulatedRunnerError.injected("diskutil addPartition failed")
      }
      guard let prev = partitions.first(where: { $0.identifier == afterIdentifier }) else {
        throw SimulatedRunnerError.injected("missing predecessor \(afterIdentifier)")
      }
      let slice = nextSliceNumber
      nextSliceNumber += 1
      let id = "disk0s\(slice)"
      let uuid = String(format: "000000%02d-0000-4000-8000-0000000000%02d", slice, slice)
      let contentType: String
      let actualSize: UInt64
      let gap: UInt64
      switch filesystem {
      case "apfs":
        contentType = "Apple_APFS"
        actualSize = sizeBytes + stubSizeDeltaBytes
        gap = 0
      case "%EFI%":
        contentType = "EFI"
        actualSize = sizeBytes
        gap = osPartitionGapBytes
      case "%Linux%":
        contentType = "Linux Filesystem"
        actualSize =
          (addPartitionCallCount == 4 && rootSizeShortfallBytes > 0)
          ? (sizeBytes - rootSizeShortfallBytes)
          : sizeBytes
        gap = 0
      default:
        contentType = filesystem
        actualSize = sizeBytes
        gap = 0
      }
      let created = StoragePartition(
        identifier: id,
        uuid: uuid,
        contentType: contentType,
        offsetBytes: prev.endBytes + gap,
        sizeBytes: actualSize,
        volumeName: label == "%noformat%" ? "" : label
      )
      partitions.append(created)
      partitions.sort { $0.offsetBytes < $1.offsetBytes }
    }

    func formatFAT32(
      partitionIdentifier: String,
      volumeLabel: String,
      volumeID: String?
    ) throws {
      commands.append(
        "formatFAT32(\(partitionIdentifier),\(volumeLabel),\(volumeID ?? "nil"))"
      )
    }
  }
#endif
