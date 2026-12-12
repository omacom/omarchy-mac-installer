#if os(macOS)
  import Foundation
  import OmarchyMacOSVM
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  final class MacOSVMTransferPartitionTests: XCTestCase {
    private let gb: UInt64 = 1_000_000_000

    func testPlannerRejectsInvalidPhysicalStoreIdentifiers() {
      let map = makeMap(freeAfterLastGB: 80)
      let invalid = [
        "",
        "disk0",
        "disk0s",
        "/dev/disk0s2",
        "disk0s2; rm -rf /",
        "disk0s2\n",
        "disk0s2 ",
        "diskAs2",
        "rdisk0s2",
      ]
      for candidate in invalid {
        XCTAssertThrowsError(
          try MacOSVMTransferPartitionPlanner.plan(
            physicalStore: candidate, map: map, physicalStoreContent: "Apple_APFS"),
          "Expected rejection for \(candidate.debugDescription)"
        ) { error in
          XCTAssertEqual(
            error as? MacOSVMTransferPartitionError,
            .invalidPhysicalStore(candidate))
        }
      }
    }

    func testPlannerRejectsWholeDiskMismatch() {
      let map = makeMap(wholeDisk: "disk1", freeAfterLastGB: 80)
      XCTAssertThrowsError(
        try MacOSVMTransferPartitionPlanner.plan(
          physicalStore: "disk0s2", map: map, physicalStoreContent: "Apple_APFS")
      ) { error in
        XCTAssertEqual(
          error as? MacOSVMTransferPartitionError,
          .wholeDiskMismatch(expected: "disk0", actual: "disk1"))
      }
    }

    func testMakeCreateCommandRejectsInvalidPrecedingIdentifiers() {
      let invalid = [
        "",
        "disk0",
        "disk1s6",
        "disk0s6;id",
        "disk0s6\n",
        "../disk0s6",
        "disk0s6 ",
      ]
      for preceding in invalid {
        XCTAssertThrowsError(
          try MacOSVMTransferPartitionPlanner.makeCreateCommand(
            wholeDisk: "disk0", precedingIdentifier: preceding, sizeMB: 50_000)
        ) { error in
          XCTAssertEqual(
            error as? MacOSVMTransferPartitionError,
            .invalidPrecedingIdentifier(preceding))
        }
      }
    }

    func testMakeCreateCommandRejectsOutOfRangeSizes() {
      for sizeMB: UInt64 in [0, 1, 38_146, 39_999, 40_000, 40_016, 50_001, 60_000, 100_000] {
        XCTAssertThrowsError(
          try MacOSVMTransferPartitionPlanner.makeCreateCommand(
            wholeDisk: "disk0", precedingIdentifier: "disk0s6", sizeMB: sizeMB)
        ) { error in
          XCTAssertEqual(
            error as? MacOSVMTransferPartitionError,
            .invalidSizeMB(sizeMB))
        }
      }
    }

    func testMakeCreateCommandUsesHardcodedExFATAndVMXFER() throws {
      for sizeMB: UInt64 in [40_017, 45_000, 50_000] {
        let command = try MacOSVMTransferPartitionPlanner.makeCreateCommand(
          wholeDisk: "disk0", precedingIdentifier: "disk0s6", sizeMB: sizeMB)
        XCTAssertEqual(
          command.diskutilArguments,
          ["addPartition", "disk0s6", "ExFAT", "VMXFER", "\(sizeMB)M"])
      }
    }

    func testPlannerShortCircuitsWhenVMXFERAlreadyExists() throws {
      let map = makeMap(freeAfterLastGB: 80, existingVMXFERIdentifier: "disk0s7")
      let action = try MacOSVMTransferPartitionPlanner.plan(
        physicalStore: "disk0s2", map: map, physicalStoreContent: "Apple_APFS")
      XCTAssertEqual(
        action,
        .reuseExisting(MacOSVMPartition(deviceIdentifier: "disk0s7", sizeBytes: 50 * gb)))
    }

    func testPlannerChooses50GBBudgetWhenLargeGapExists() throws {
      let map = makeMap(freeAfterLastGB: 80)
      let action = try MacOSVMTransferPartitionPlanner.plan(
        physicalStore: "disk0s2", map: map, physicalStoreContent: "Apple_APFS")
      guard case .create(let command) = action else {
        return XCTFail("Expected .create, got \(action)")
      }
      XCTAssertEqual(command.wholeDisk, "disk0")
      XCTAssertEqual(command.precedingIdentifier, "disk0s6")
      XCTAssertEqual(command.sizeMB, 50_000)
      XCTAssertEqual(
        command.diskutilArguments,
        ["addPartition", "disk0s6", "ExFAT", "VMXFER", "50000M"])
    }

    func testPlannerFallsBackToASmallerSizeWhenGapIsBetween40And50GB() throws {
      let exact40 = makeMap(freeAfterLastGB: 40, includeTrailingReserveSlack: true)
      XCTAssertThrowsError(
        try MacOSVMTransferPartitionPlanner.plan(
          physicalStore: "disk0s2", map: exact40, physicalStoreContent: "Apple_APFS")
      ) { error in
        XCTAssertEqual(
          error as? MacOSVMTransferPartitionError,
          .insufficientFreeSpace(
            requiredBytes: MacOSVMTransferPartitionPlanner.minimumNewGapBytes))
      }

      let mid45 = makeMap(freeAfterLastGB: 45, includeTrailingReserveSlack: true)
      guard
        case .create(let command45) = try MacOSVMTransferPartitionPlanner.plan(
          physicalStore: "disk0s2", map: mid45, physicalStoreContent: "Apple_APFS")
      else {
        return XCTFail("Expected fallback .create for 45 GB gap")
      }
      XCTAssertTrue(MacOSVMTransferPartitionPlanner.allowedSizeMBRange.contains(command45.sizeMB))
      XCTAssertEqual(command45.sizeMB, 44_983)
      XCTAssertLessThanOrEqual(command45.sizeMB * 1_000_000, 45 * gb)
    }

    func testPlannerRefusesWhenTheDiskHasNoFreeGapAtAll() {
      let map = MacOSVMPartitionMap(
        wholeDisk: "disk0",
        diskBytes: 300 * gb + 500_020_480 + MacOSVMPartitionMap.trailingReserveBytes,
        entries: [
          MacOSVMPartitionMap.Entry(
            deviceIdentifier: "disk0s1", offsetBytes: 20_480, sizeBytes: 500_000_000,
            volumeName: "iSCPreboot"),
          MacOSVMPartitionMap.Entry(
            deviceIdentifier: "disk0s2", offsetBytes: 500_020_480, sizeBytes: 300 * gb,
            volumeName: "Macintosh HD"),
        ])
      XCTAssertThrowsError(
        try MacOSVMTransferPartitionPlanner.plan(
          physicalStore: "disk0s2", map: map, physicalStoreContent: "Apple_APFS")
      ) { error in
        XCTAssertEqual(
          error as? MacOSVMTransferPartitionError,
          .insufficientFreeSpace(
            requiredBytes: MacOSVMTransferPartitionPlanner.minimumNewGapBytes))
      }
    }

    func testPlannerRefusesTwoVMXFERVolumesBeforeTouchingTheDisk() {
      var map = makeMap(freeAfterLastGB: 80, existingVMXFERIdentifier: "disk0s7")
      map = MacOSVMPartitionMap(
        wholeDisk: "disk0", diskBytes: map.diskBytes + 50 * gb,
        entries: map.entries + [
          MacOSVMPartitionMap.Entry(
            deviceIdentifier: "disk0s8", offsetBytes: map.diskBytes, sizeBytes: 45 * gb,
            volumeName: MacOSVMTransfer.volumeName, fileSystemType: "exfat")
        ])
      XCTAssertNil(map.transferPartition)
      XCTAssertThrowsError(
        try MacOSVMTransferPartitionPlanner.plan(
          physicalStore: "disk0s2", map: map, physicalStoreContent: "Apple_APFS")
      ) { error in
        XCTAssertEqual(
          error as? MacOSVMTransferPartitionError,
          .duplicateTransferPartitions(["disk0s7", "disk0s8"]))
      }
      let disks = RecordingTransferDisks(
        initialMap: map, updatedMap: map, mountPointAfterCreation: nil)
      XCTAssertThrowsError(
        try MacOSVMTransferPartitionManager(disks: disks).ensure(physicalStore: "disk0s2"))
      XCTAssertTrue(disks.addedCommands.isEmpty)
    }

    func testPlannerRefusesAnExistingVMXFERThatIsNotExFATOrTooSmall() {
      let fat = makeMap(
        freeAfterLastGB: 80, existingVMXFERIdentifier: "disk0s7", existingFileSystemType: "msdos")
      XCTAssertThrowsError(
        try MacOSVMTransferPartitionPlanner.plan(
          physicalStore: "disk0s2", map: fat, physicalStoreContent: "Apple_APFS")
      ) { error in
        XCTAssertEqual(
          error as? MacOSVMTransferPartitionError, .existingPartitionNotExFAT("disk0s7", "msdos"))
      }
      let small = makeMap(
        freeAfterLastGB: 80, existingVMXFERIdentifier: "disk0s7", existingSizeGB: 30)
      XCTAssertThrowsError(
        try MacOSVMTransferPartitionPlanner.plan(
          physicalStore: "disk0s2", map: small, physicalStoreContent: "Apple_APFS")
      ) { error in
        XCTAssertEqual(
          error as? MacOSVMTransferPartitionError,
          .existingPartitionTooSmall("disk0s7", 30 * gb))
      }
    }

    func testPlannerNeverUsesTheGapRightAfterTheMacOSContainer() throws {
      let map = MacOSVMPartitionMap(
        wholeDisk: "disk0", diskBytes: 1_000 * gb,
        entries: [
          MacOSVMPartitionMap.Entry(
            deviceIdentifier: "disk0s1", offsetBytes: 20_480, sizeBytes: 500_000_000,
            volumeName: "iSCPreboot"),
          MacOSVMPartitionMap.Entry(
            deviceIdentifier: "disk0s2", offsetBytes: 500_020_480, sizeBytes: 400 * gb,
            volumeName: "Macintosh HD"),
          MacOSVMPartitionMap.Entry(
            deviceIdentifier: "disk0s6", offsetBytes: 490 * gb, sizeBytes: 450 * gb,
            volumeName: "OMARCHY_ROOT"),
        ])
      XCTAssertEqual(map.gaps.count, 2)
      guard
        case .create(let command) = try MacOSVMTransferPartitionPlanner.plan(
          physicalStore: "disk0s2", map: map, physicalStoreContent: "Apple_APFS")
      else {
        return XCTFail("Expected .create")
      }
      XCTAssertEqual(command.precedingIdentifier, "disk0s6")
    }

    func testPlannerRejectsMissingOrTooSmallGap() {
      let map = makeMap(freeAfterLastGB: 39)
      XCTAssertThrowsError(
        try MacOSVMTransferPartitionPlanner.plan(
          physicalStore: "disk0s2", map: map, physicalStoreContent: "Apple_APFS")
      ) { error in
        XCTAssertEqual(
          error as? MacOSVMTransferPartitionError,
          .insufficientFreeSpace(
            requiredBytes: MacOSVMTransferPartitionPlanner.minimumNewGapBytes))
      }
    }

    func testManagerShortCircuitsExistingPartitionWithoutMutatingOrUnmounting() throws {
      let existingMap = makeMap(freeAfterLastGB: 80, existingVMXFERIdentifier: "disk0s7")
      let disks = RecordingTransferDisks(
        initialMap: existingMap,
        updatedMap: existingMap,
        mountPointAfterCreation: "/Volumes/VMXFER")
      let reply = try MacOSVMTransferPartitionManager(disks: disks).ensure(physicalStore: "disk0s2")
      XCTAssertEqual(
        reply, MacOSVMTransferPartitionReply(deviceIdentifier: "disk0s7", created: false))
      XCTAssertTrue(disks.addedCommands.isEmpty)
      XCTAssertTrue(disks.unmountedIdentifiers.isEmpty)
    }

    func testManagerCreatesPartitionAndUnmountsRootAutoMount() throws {
      let initialMap = makeMap(freeAfterLastGB: 80)
      let updatedMap = makeMap(freeAfterLastGB: 30, existingVMXFERIdentifier: "disk0s7")
      let disks = RecordingTransferDisks(
        initialMap: initialMap,
        updatedMap: updatedMap,
        mountPointAfterCreation: "/Volumes/VMXFER")

      let reply = try MacOSVMTransferPartitionManager(disks: disks).ensure(physicalStore: "disk0s2")

      XCTAssertEqual(
        reply, MacOSVMTransferPartitionReply(deviceIdentifier: "disk0s7", created: true))
      XCTAssertEqual(disks.addedCommands.count, 1)
      XCTAssertEqual(
        disks.addedCommands.first?.diskutilArguments,
        ["addPartition", "disk0s6", "ExFAT", "VMXFER", "50000M"])
      XCTAssertEqual(disks.unmountedIdentifiers, ["disk0s7"])
      XCTAssertEqual(disks.unmountForceAllowed, [true])
      XCTAssertEqual(disks.boundedBy, [MacOSVMTransferPartitionPlanner.overallDeadline])
    }

    func testManagerSkipsUnmountWhenNewPartitionIsNotAutoMounted() throws {
      let initialMap = makeMap(freeAfterLastGB: 80)
      let updatedMap = makeMap(freeAfterLastGB: 30, existingVMXFERIdentifier: "disk0s7")
      let disks = RecordingTransferDisks(
        initialMap: initialMap,
        updatedMap: updatedMap,
        mountPointAfterCreation: nil)

      let reply = try MacOSVMTransferPartitionManager(disks: disks).ensure(physicalStore: "disk0s2")

      XCTAssertEqual(
        reply, MacOSVMTransferPartitionReply(deviceIdentifier: "disk0s7", created: true))
      XCTAssertEqual(disks.addedCommands.count, 1)
      XCTAssertTrue(disks.unmountedIdentifiers.isEmpty)
    }

    func testManagerFailsWhenCreatedPartitionIsNotFoundOnReread() {
      let initialMap = makeMap(freeAfterLastGB: 80)
      let disks = RecordingTransferDisks(
        initialMap: initialMap,
        updatedMap: initialMap,
        mountPointAfterCreation: nil)

      XCTAssertThrowsError(
        try MacOSVMTransferPartitionManager(disks: disks).ensure(physicalStore: "disk0s2")
      ) { error in
        XCTAssertEqual(
          error as? MacOSVMTransferPartitionError,
          .partitionNotFoundAfterCreation)
      }
    }

    func testManagerFailsWhenRootAutoMountCannotBeUnmounted() {
      let initialMap = makeMap(freeAfterLastGB: 80)
      let updatedMap = makeMap(freeAfterLastGB: 30, existingVMXFERIdentifier: "disk0s7")
      let disks = RecordingTransferDisks(
        initialMap: initialMap,
        updatedMap: updatedMap,
        mountPointAfterCreation: "/Volumes/VMXFER",
        unmountError: MacOSVMTransferPartitionError.unmountFailed("busy"))

      XCTAssertThrowsError(
        try MacOSVMTransferPartitionManager(disks: disks).ensure(physicalStore: "disk0s2")
      ) { error in
        XCTAssertEqual(
          error as? MacOSVMTransferPartitionError,
          .unmountFailed("busy"))
      }
    }

    func testServerAndEndpointCreateVMXFERAndHonorWorkLock() async throws {
      let root = FileManager.default.temporaryDirectory.appendingPathComponent(
        "omarchy-vmxfer-test-\(UUID().uuidString.lowercased())", isDirectory: true)
      try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: root) }

      let work = HelperWorkState()
      let initialMap = makeMap(freeAfterLastGB: 80)
      let updatedMap = makeMap(freeAfterLastGB: 30, existingVMXFERIdentifier: "disk0s7")
      let disks = RecordingTransferDisks(
        initialMap: initialMap,
        updatedMap: updatedMap,
        mountPointAfterCreation: "/Volumes/VMXFER")
      let awake = HelperKeepAwakeSpy()
      let server = ClosedEngineHelperServer(
        workingDirectory: root,
        executor: UnusedHandoffExecutor(),
        credentialValidator: UnusedCredentialValidator(),
        removalDisks: UnusedTransferRemovalDisks(),
        removalAdminValidator: { _ in },
        vmTransferDisks: disks,
        work: work,
        keepAwakeFactory: { _ in awake }
      )
      let endpoint = ClosedEngineXPCServiceEndpoint(server: server)

      let noInstall = try await callEndpoint(endpoint, physicalStore: "disk0s2")
      XCTAssertNil(noInstall.deviceIdentifier)
      XCTAssertEqual(
        noInstall.message,
        "The helper no longer knows the Omarchy installation it finished on this disk, which happens when it restarted since. Retrying won’t help: skip the macOS VM. You can set it up later: `omarchy-macos-vm install` in Omarchy shows the manual macOS step."
      )
      XCTAssertTrue(disks.addedCommands.isEmpty)

      await server.recordCompletedInstall(
        storeIdentifier: "disk1", offsetBytes: 1, lengthBytes: 2)
      let otherDisk = try await callEndpoint(endpoint, physicalStore: "disk0s2")
      XCTAssertNil(otherDisk.deviceIdentifier)
      XCTAssertEqual(
        otherDisk.message,
        "The Omarchy installation this helper finished is on another disk, so it won’t add VMXFER to this one."
      )
      XCTAssertTrue(disks.addedCommands.isEmpty)

      await server.recordCompletedInstall(
        storeIdentifier: "disk0", offsetBytes: 1, lengthBytes: 2)
      let unauthorized = try await callEndpoint(
        endpoint, physicalStore: "disk0s2", password: "wrong")
      XCTAssertNil(unauthorized.deviceIdentifier)
      XCTAssertEqual(unauthorized.message, "The administrator name or password wasn’t accepted.")
      XCTAssertTrue(disks.addedCommands.isEmpty)

      try work.beginJob()
      let busyReply = try await callEndpoint(endpoint, physicalStore: "disk0s2")
      XCTAssertNil(busyReply.deviceIdentifier)
      XCTAssertEqual(
        busyReply.message, "The helper is busy with another operation. Try again in a moment.")
      XCTAssertTrue(disks.addedCommands.isEmpty)
      work.endJob()

      let invalidReply = try await callEndpoint(endpoint, physicalStore: "disk0s2;id")
      XCTAssertNil(invalidReply.deviceIdentifier)
      XCTAssertEqual(invalidReply.message, "Unexpected disk identifier (disk0s2;id).")
      XCTAssertTrue(disks.addedCommands.isEmpty)

      XCTAssertEqual(awake.acquireCount, 0)
      let okReply = try await callEndpoint(endpoint, physicalStore: "disk0s2")
      XCTAssertEqual(awake.acquireCount, 1)
      XCTAssertEqual(awake.releaseCount, 1)
      XCTAssertEqual(
        okReply, MacOSVMTransferPartitionReply(deviceIdentifier: "disk0s7", created: true))
      XCTAssertEqual(disks.addedCommands.count, 1)
      XCTAssertEqual(disks.unmountedIdentifiers, ["disk0s7"])
    }

    func testDiskutilOperatorRefusesNonInternalDisk() throws {
      let operatorUnderTest = DiskutilMacOSVMTransferOperator(commands: { arguments in
        if arguments == ["info", "-plist", "disk2"] {
          return try Self.plistData([
            "Internal": false,
            "WholeDisk": true,
            "Content": "GUID_partition_scheme",
          ])
        }
        XCTFail("Unexpected diskutil call: \(arguments)")
        return Data()
      })

      XCTAssertThrowsError(try operatorUnderTest.partitionMap(forWholeDisk: "disk2")) { error in
        XCTAssertEqual(error as? MacOSVMTransferPartitionError, .nonInternalDisk("disk2"))
      }
    }

    func testDiskutilOperatorUnmountFallsBackToForceWhenRegularUnmountFails() throws {
      final class Recorder: @unchecked Sendable {
        let lock = NSLock()
        var calls = [[String]]()
        var mounted = true
      }
      let recorder = Recorder()
      let operatorUnderTest = DiskutilMacOSVMTransferOperator(commands: { arguments in
        recorder.lock.withLock { recorder.calls.append(arguments) }
        switch arguments {
        case ["unmount", "disk0s7"]:
          throw MacOSVMTransferPartitionError.diskutilFailed("dissented by mds_stores")
        case ["unmount", "force", "disk0s7"]:
          recorder.lock.withLock { recorder.mounted = false }
          return Data()
        case ["info", "-plist", "disk0s7"]:
          let mount = recorder.lock.withLock { recorder.mounted ? "/Volumes/VMXFER" : "" }
          return try Self.plistData(["MountPoint": mount])
        default:
          XCTFail("Unexpected diskutil call: \(arguments)")
          return Data()
        }
      })

      try operatorUnderTest.unmount("disk0s7", allowingForce: true)
      XCTAssertEqual(
        recorder.lock.withLock { recorder.calls },
        [
          ["unmount", "disk0s7"],
          ["unmount", "force", "disk0s7"],
          ["info", "-plist", "disk0s7"],
        ])
    }

    func testPlannerRefusesAPhysicalStoreMissingFromTheMap() {
      let map = Self.gapAfterMacOSMap(gb: gb)
      XCTAssertThrowsError(
        try MacOSVMTransferPartitionPlanner.plan(
          physicalStore: "disk0s9", map: map, physicalStoreContent: "Apple_APFS")
      ) { error in
        XCTAssertEqual(
          error as? MacOSVMTransferPartitionError, .physicalStoreNotMacOSContainer("disk0s9"))
      }
    }

    func testPlannerRefusesAPhysicalStoreThatIsNotAnAPFSContainer() {
      let map = Self.gapAfterMacOSMap(gb: gb)
      for content: String? in [nil, "", "Linux Filesystem", "Apple_APFS_Recovery", "apfs"] {
        XCTAssertThrowsError(
          try MacOSVMTransferPartitionPlanner.plan(
            physicalStore: "disk0s6", map: map, physicalStoreContent: content),
          "Expected refusal for \(String(describing: content))"
        ) { error in
          XCTAssertEqual(
            error as? MacOSVMTransferPartitionError, .physicalStoreNotMacOSContainer("disk0s6"))
        }
      }
    }

    func testManagerRefusesAStoreThatIsNotTheRunningMacOSContainer() {
      let map = makeMap(freeAfterLastGB: 80)
      let cases: [(running: [String], contents: [String: String])] = [
        (["disk0s3"], ["disk0s2": "Apple_APFS"]),
        (["disk0s2", "disk0s3"], ["disk0s2": "Apple_APFS"]),
        ([], ["disk0s2": "Apple_APFS"]),
        (["disk0s2"], ["disk0s2": "Linux Filesystem"]),
      ]
      for (running, contents) in cases {
        let disks = RecordingTransferDisks(
          initialMap: map, updatedMap: map, mountPointAfterCreation: nil,
          runningStores: running, contents: contents)
        XCTAssertThrowsError(
          try MacOSVMTransferPartitionManager(disks: disks).ensure(physicalStore: "disk0s2")
        ) { error in
          XCTAssertEqual(
            error as? MacOSVMTransferPartitionError, .physicalStoreNotMacOSContainer("disk0s2"))
        }
        XCTAssertTrue(disks.addedCommands.isEmpty)
      }
    }

    func testAllowedSizeRangeFollowsTheBudget() {
      let range = MacOSVMTransferPartitionPlanner.allowedSizeMBRange
      XCTAssertEqual(range.lowerBound, MacOSVMTransferPartitionPlanner.minimumNewSizeMB)
      XCTAssertEqual(range.upperBound, MacOSVMBudget.newTransferPartitionBytes / 1_000_000)
      XCTAssertTrue(range.contains(MacOSVMBudget.newTransferPartitionBytes / 1_000_000))
      XCTAssertFalse(range.contains(MacOSVMBudget.minimumTransferPartitionBytes / 1_000_000))
    }

    func testMinimumNewSizeIsTheReuseMinimumPlusSlackRoundedUp() {
      let slack = MacOSVMTransferPartitionPlanner.alignmentSlackBytes
      let minimumMB = MacOSVMTransferPartitionPlanner.minimumNewSizeMB
      XCTAssertEqual(minimumMB, 40_017)
      XCTAssertGreaterThanOrEqual(
        minimumMB * 1_000_000 - slack, MacOSVMBudget.minimumTransferPartitionBytes)
      XCTAssertLessThan(
        (minimumMB - 1) * 1_000_000 - slack, MacOSVMBudget.minimumTransferPartitionBytes)
      XCTAssertEqual(MacOSVMTransferPartitionPlanner.minimumNewGapBytes, 40_033_777_216)
      XCTAssertEqual(MacOSVMTransferPartitionPlanner.ceilingMB(0), 0)
      XCTAssertEqual(MacOSVMTransferPartitionPlanner.ceilingMB(1), 1)
      XCTAssertEqual(MacOSVMTransferPartitionPlanner.ceilingMB(1_000_000), 1)
      XCTAssertEqual(MacOSVMTransferPartitionPlanner.ceilingMB(1_000_001), 2)
      XCTAssertEqual(MacOSVMTransferPartitionPlanner.ceilingMB(.max), 18_446_744_073_710)
      XCTAssertEqual(
        MacOSVMTransferPartitionError.insufficientFreeSpace(
          requiredBytes: MacOSVMTransferPartitionPlanner.minimumNewGapBytes
        ).errorDescription,
        "There isn’t 40034 MB of free space left after Omarchy for the VMXFER partition.")
    }

    func testPlanReviewNeverOffersACreationTheHelperRefuses() throws {
      let freeAfterOmarchy = MacOSVMBudget.newTransferPartitionBytes
      let review = MacOSVMSpace.evaluate(
        host: MacOSVMHostFacts(
          transferPartition: nil, transferAlreadyStaged: false, macOSFreeBytes: 500 * gb),
        omarchyBytes: 200 * gb, freeAfterOmarchyBytes: freeAfterOmarchy,
        macOSFreeAfterInstallBytes: 500 * gb)
      XCTAssertEqual(review.isAvailable, true, review.text)
      XCTAssertFalse(
        MacOSVMSpace.evaluate(
          host: MacOSVMHostFacts(
            transferPartition: nil, transferAlreadyStaged: false, macOSFreeBytes: 500 * gb),
          omarchyBytes: 200 * gb, freeAfterOmarchyBytes: freeAfterOmarchy - 1,
          macOSFreeAfterInstallBytes: 500 * gb
        ).isAvailable)
      let gap = freeAfterOmarchy - MacOSVMPartitionMap.trailingReserveBytes
      XCTAssertGreaterThanOrEqual(gap, MacOSVMTransferPartitionPlanner.minimumNewGapBytes)
      guard
        case .create(let command) = try MacOSVMTransferPartitionPlanner.plan(
          physicalStore: "disk0s2", map: mapWithGap(gap), physicalStoreContent: "Apple_APFS")
      else {
        return XCTFail("Expected .create")
      }
      XCTAssertEqual(command.sizeMB, 49_982)
    }

    func testPlannerLeavesAlignmentSlackAtTheBoundaries() throws {
      let slack = MacOSVMTransferPartitionPlanner.alignmentSlackBytes
      XCTAssertEqual(slack, 16 * 1024 * 1024)
      let minimumGap = MacOSVMTransferPartitionPlanner.minimumNewGapBytes
      let expectations: [(gap: UInt64, sizeMB: UInt64)] = [
        (50 * gb + slack, 50_000),
        (50 * gb, 49_983),
        (50 * gb + slack - 1, 49_999),
        (45 * gb, 44_983),
        (minimumGap + 1_000_000, 40_018),
        (minimumGap + 999_999, 40_017),
        (minimumGap, 40_017),
      ]
      for (gapBytes, sizeMB) in expectations {
        let action = try MacOSVMTransferPartitionPlanner.plan(
          physicalStore: "disk0s2", map: mapWithGap(gapBytes),
          physicalStoreContent: "Apple_APFS")
        guard case .create(let command) = action else {
          return XCTFail("Expected .create for a \(gapBytes)-byte gap, got \(action)")
        }
        XCTAssertEqual(command.sizeMB, sizeMB, "gap \(gapBytes)")
        XCTAssertLessThanOrEqual(command.sizeMB * 1_000_000, gapBytes)
        if gapBytes >= 40 * gb + slack {
          XCTAssertLessThanOrEqual(command.sizeMB * 1_000_000 + slack, gapBytes)
        }
      }
      for gapBytes in [
        minimumGap - 1, 40 * gb + slack + 1_000_000, 40 * gb + slack, 40 * gb, 40 * gb - 1,
      ] {
        XCTAssertThrowsError(
          try MacOSVMTransferPartitionPlanner.plan(
            physicalStore: "disk0s2", map: mapWithGap(gapBytes),
            physicalStoreContent: "Apple_APFS"), "gap \(gapBytes)"
        ) { error in
          XCTAssertEqual(
            error as? MacOSVMTransferPartitionError,
            .insufficientFreeSpace(
              requiredBytes: MacOSVMTransferPartitionPlanner.minimumNewGapBytes))
        }
      }
    }

    func testVerifyCreatedAcceptsTheRequestedPartition() throws {
      let command = try MacOSVMTransferPartitionPlanner.makeCreateCommand(
        wholeDisk: "disk0", precedingIdentifier: "disk0s6", sizeMB: 50_000)
      let before = makeMap(freeAfterLastGB: 80)
      let after = makeMap(freeAfterLastGB: 30, existingVMXFERIdentifier: "disk0s7")
      XCTAssertNoThrow(
        try MacOSVMTransferPartitionManager.verifyCreated(
          "disk0s7", command: command, before: before, after: after))
      let aligned = replacingVMXFER(in: after, sizeBytes: 50 * gb - 4 * 1024 * 1024)
      XCTAssertNoThrow(
        try MacOSVMTransferPartitionManager.verifyCreated(
          "disk0s7", command: command, before: before, after: aligned))
    }

    func testVerifyCreatedRefusesAPartitionThatIsNotTheOneAskedFor() throws {
      let command = try MacOSVMTransferPartitionPlanner.makeCreateCommand(
        wholeDisk: "disk0", precedingIdentifier: "disk0s6", sizeMB: 50_000)
      let before = makeMap(freeAfterLastGB: 80)
      let good = makeMap(freeAfterLastGB: 30, existingVMXFERIdentifier: "disk0s7")
      let cases: [(String, MacOSVMPartitionMap, MacOSVMPartitionMap)] = [
        ("wrong size", before, replacingVMXFER(in: good, sizeBytes: 45 * gb)),
        ("too big", before, replacingVMXFER(in: good, sizeBytes: 50 * gb + 32 * 1024 * 1024)),
        ("no file system", before, replacingVMXFER(in: good, fileSystemType: .some(nil))),
        ("FAT", before, replacingVMXFER(in: good, fileSystemType: "msdos")),
        ("not after disk0s6", before, replacingVMXFER(in: good, offsetShift: 1 * gb)),
        ("already there", good, good),
      ]
      for (label, before, after) in cases {
        XCTAssertThrowsError(
          try MacOSVMTransferPartitionManager.verifyCreated(
            "disk0s7", command: command, before: before, after: after), label
        ) { error in
          guard case .createdPartitionMismatch = error as? MacOSVMTransferPartitionError else {
            return XCTFail("\(label): unexpected \(error)")
          }
        }
      }
      let elsewhere = try MacOSVMTransferPartitionPlanner.makeCreateCommand(
        wholeDisk: "disk0", precedingIdentifier: "disk0s2", sizeMB: 50_000)
      XCTAssertThrowsError(
        try MacOSVMTransferPartitionManager.verifyCreated(
          "disk0s7", command: elsewhere, before: before, after: good))
    }

    func testCreationAndReuseAgreeAtTheSmallestNewSize() throws {
      let before = mapWithGap(MacOSVMTransferPartitionPlanner.minimumNewGapBytes)
      guard
        case .create(let command) = try MacOSVMTransferPartitionPlanner.plan(
          physicalStore: "disk0s2", map: before, physicalStoreContent: "Apple_APFS")
      else {
        return XCTFail("Expected .create")
      }
      XCTAssertEqual(command.sizeMB, 40_017)
      let slack = MacOSVMTransferPartitionPlanner.alignmentSlackBytes
      let smallest = command.sizeMB * 1_000_000 - slack
      XCTAssertEqual(smallest, 40_000_222_784)
      let aligned = mapWithCreatedVMXFER(after: before, sizeBytes: smallest)
      XCTAssertNoThrow(
        try MacOSVMTransferPartitionManager.verifyCreated(
          "disk0s7", command: command, before: before, after: aligned))
      XCTAssertEqual(
        try MacOSVMTransferPartitionPlanner.plan(
          physicalStore: "disk0s2", map: aligned, physicalStoreContent: "Apple_APFS"),
        .reuseExisting(MacOSVMPartition(deviceIdentifier: "disk0s7", sizeBytes: smallest)))
      XCTAssertThrowsError(
        try MacOSVMTransferPartitionManager.verifyCreated(
          "disk0s7", command: command, before: before,
          after: mapWithCreatedVMXFER(after: before, sizeBytes: smallest - 1)))

      let tooSmall = mapWithCreatedVMXFER(after: before, sizeBytes: 40 * gb - 10_000_000)
      XCTAssertThrowsError(
        try MacOSVMTransferPartitionManager.verifyCreated(
          "disk0s7", command: command, before: before, after: tooSmall)
      ) { error in
        guard case .createdPartitionMismatch = error as? MacOSVMTransferPartitionError else {
          return XCTFail("Unexpected \(error)")
        }
      }
      XCTAssertThrowsError(
        try MacOSVMTransferPartitionPlanner.plan(
          physicalStore: "disk0s2", map: tooSmall, physicalStoreContent: "Apple_APFS")
      ) { error in
        XCTAssertEqual(
          error as? MacOSVMTransferPartitionError,
          .existingPartitionTooSmall("disk0s7", 40 * gb - 10_000_000))
      }
      let bare = MacOSVMTransferPartitionPlanner.CreateCommand(
        wholeDisk: "disk0", precedingIdentifier: "disk0s6", sizeMB: 40_000)
      XCTAssertThrowsError(
        try MacOSVMTransferPartitionManager.verifyCreated(
          "disk0s7", command: bare, before: before,
          after: mapWithCreatedVMXFER(after: before, sizeBytes: 40 * gb))
      ) { error in
        XCTAssertEqual(error as? MacOSVMTransferPartitionError, .invalidSizeMB(40_000))
      }
    }

    func testVerifyCreatedRefusesAnOverflowingSizeWithoutTrapping() throws {
      let before = mapWithGap(50 * gb + MacOSVMTransferPartitionPlanner.alignmentSlackBytes)
      let command = try MacOSVMTransferPartitionPlanner.makeCreateCommand(
        wholeDisk: "disk0", precedingIdentifier: "disk0s6", sizeMB: 50_000)
      for size in [UInt64.max, UInt64.max - 1, UInt64.max - 16 * 1024 * 1024 + 1] {
        XCTAssertThrowsError(
          try MacOSVMTransferPartitionManager.verifyCreated(
            "disk0s7", command: command, before: before,
            after: mapWithCreatedVMXFER(after: before, sizeBytes: size)), "\(size)"
        ) { error in
          guard case .createdPartitionMismatch = error as? MacOSVMTransferPartitionError else {
            return XCTFail("Unexpected \(error)")
          }
        }
      }
      let huge = MacOSVMTransferPartitionPlanner.CreateCommand(
        wholeDisk: "disk0", precedingIdentifier: "disk0s6", sizeMB: .max)
      XCTAssertThrowsError(
        try MacOSVMTransferPartitionManager.verifyCreated(
          "disk0s7", command: huge, before: before,
          after: mapWithCreatedVMXFER(after: before, sizeBytes: 50 * gb)))
    }

    func testManagerRefusesAMarginalGapWithoutWritingAnything() throws {
      let slack = MacOSVMTransferPartitionPlanner.alignmentSlackBytes
      let minimumGap = MacOSVMTransferPartitionPlanner.minimumNewGapBytes
      for gapBytes in [40 * gb, 40 * gb + slack, minimumGap - 1] {
        let before = mapWithGap(gapBytes)
        let disks = RecordingTransferDisks(
          initialMap: before,
          updatedMap: mapWithCreatedVMXFER(after: before, sizeBytes: 39_990_000_000),
          mountPointAfterCreation: "/Volumes/VMXFER")
        XCTAssertThrowsError(
          try MacOSVMTransferPartitionManager(disks: disks).ensure(physicalStore: "disk0s2"),
          "gap \(gapBytes)"
        ) { error in
          XCTAssertEqual(
            error as? MacOSVMTransferPartitionError,
            .insufficientFreeSpace(requiredBytes: minimumGap))
        }
        XCTAssertTrue(disks.addedCommands.isEmpty, "gap \(gapBytes)")
        XCTAssertTrue(disks.unmountForceAllowed.isEmpty, "gap \(gapBytes)")
        XCTAssertTrue(disks.ownerQueries.isEmpty, "gap \(gapBytes)")
      }
    }

    func testManagerCreatesAtTheFirstSafeGapAndTheNextRunReusesIt() throws {
      let before = mapWithGap(MacOSVMTransferPartitionPlanner.minimumNewGapBytes)
      let smallest = 40_017 * 1_000_000 - MacOSVMTransferPartitionPlanner.alignmentSlackBytes
      let created = mapWithCreatedVMXFER(after: before, sizeBytes: smallest)
      let first = RecordingTransferDisks(
        initialMap: before, updatedMap: created, mountPointAfterCreation: nil)
      XCTAssertEqual(
        try MacOSVMTransferPartitionManager(disks: first).ensure(physicalStore: "disk0s2"),
        MacOSVMTransferPartitionReply(deviceIdentifier: "disk0s7", created: true))
      XCTAssertEqual(first.addedCommands.map(\.sizeMB), [40_017])
      let rerun = RecordingTransferDisks(
        initialMap: created, updatedMap: created, mountPointAfterCreation: nil)
      XCTAssertEqual(
        try MacOSVMTransferPartitionManager(disks: rerun).ensure(physicalStore: "disk0s2"),
        MacOSVMTransferPartitionReply(deviceIdentifier: "disk0s7", created: false))
      XCTAssertTrue(rerun.addedCommands.isEmpty)
    }

    func testManagerReusesAnExistingPartitionAtExactlyTheReuseMinimum() throws {
      let exact = makeMap(
        freeAfterLastGB: 0, existingVMXFERIdentifier: "disk0s7", existingSizeGB: 40)
      let disks = RecordingTransferDisks(
        initialMap: exact, updatedMap: exact, mountPointAfterCreation: nil)
      XCTAssertEqual(
        try MacOSVMTransferPartitionManager(disks: disks).ensure(physicalStore: "disk0s2"),
        MacOSVMTransferPartitionReply(deviceIdentifier: "disk0s7", created: false))
      XCTAssertTrue(disks.addedCommands.isEmpty)
      XCTAssertTrue(disks.unmountForceAllowed.isEmpty)
    }

    func testManagerRefusesToReportAWronglySizedNewPartition() {
      let disks = RecordingTransferDisks(
        initialMap: makeMap(freeAfterLastGB: 80),
        updatedMap: makeMap(
          freeAfterLastGB: 35, existingVMXFERIdentifier: "disk0s7", existingSizeGB: 45),
        mountPointAfterCreation: "/Volumes/VMXFER")
      XCTAssertThrowsError(
        try MacOSVMTransferPartitionManager(disks: disks).ensure(physicalStore: "disk0s2")
      ) { error in
        guard case .createdPartitionMismatch = error as? MacOSVMTransferPartitionError else {
          return XCTFail("Unexpected \(error)")
        }
      }
      XCTAssertEqual(disks.addedCommands.count, 1)
      XCTAssertTrue(disks.unmountedIdentifiers.isEmpty)
    }

    func testDiskutilOperatorBuildsTheMapFromListAndPerSliceInfo() throws {
      let calls = CallLog()
      let operatorUnderTest = DiskutilMacOSVMTransferOperator(commands: { arguments in
        calls.append(arguments)
        switch arguments {
        case ["info", "-plist", "disk0"]:
          return try Self.plistData([
            "Internal": true, "WholeDisk": true, "Content": "GUID_partition_scheme",
          ])
        case ["list", "-plist", "disk0"]:
          return try Self.listPlist(["disk0s1", "disk0s2", "disk0s6"])
        case ["info", "-plist", "disk0s1"]:
          return try Self.plistData(["PartitionMapPartitionOffset": 20_480])
        case ["info", "-plist", "disk0s2"]:
          return try Self.plistData([
            "PartitionMapPartitionOffset": 600_000_000, "Content": "Apple_APFS",
          ])
        case ["info", "-plist", "disk0s6"]:
          return try Self.plistData([
            "PartitionMapPartitionOffset": 300_600_000_000, "FilesystemType": "exfat",
            "VolumeName": "VMXFER",
          ])
        default:
          XCTFail("Unexpected diskutil call: \(arguments)")
          return Data()
        }
      })

      let map = try operatorUnderTest.partitionMap(forWholeDisk: "disk0")
      XCTAssertEqual(map.wholeDisk, "disk0")
      XCTAssertEqual(map.diskBytes, 1_000 * gb)
      XCTAssertEqual(map.entries.map(\.deviceIdentifier), ["disk0s1", "disk0s2", "disk0s6"])
      XCTAssertEqual(map.entries.map(\.offsetBytes), [20_480, 600_000_000, 300_600_000_000])
      XCTAssertEqual(
        map.transferPartition, MacOSVMPartition(deviceIdentifier: "disk0s6", sizeBytes: 50 * gb))
      XCTAssertEqual(
        calls.all,
        [
          ["info", "-plist", "disk0"],
          ["list", "-plist", "disk0"],
          ["info", "-plist", "disk0s1"],
          ["info", "-plist", "disk0s2"],
          ["info", "-plist", "disk0s6"],
        ])
    }

    func testDiskutilOperatorRejectsAForeignIdentifierInTheList() {
      let calls = CallLog()
      let operatorUnderTest = DiskutilMacOSVMTransferOperator(commands: { arguments in
        calls.append(arguments)
        switch arguments {
        case ["info", "-plist", "disk0"]:
          return try Self.plistData([
            "Internal": true, "WholeDisk": true, "Content": "GUID_partition_scheme",
          ])
        case ["list", "-plist", "disk0"]:
          return try Self.listPlist(["disk0s1", "disk1s2"])
        case ["info", "-plist", "disk0s1"]:
          return try Self.plistData(["PartitionMapPartitionOffset": 20_480])
        default:
          XCTFail("Unexpected diskutil call: \(arguments)")
          return Data()
        }
      })
      XCTAssertThrowsError(try operatorUnderTest.partitionMap(forWholeDisk: "disk0")) { error in
        XCTAssertEqual(
          error as? MacOSVMTransferPartitionError, .invalidPrecedingIdentifier("disk1s2"))
      }
      XCTAssertFalse(calls.all.contains(["info", "-plist", "disk1s2"]))
    }

    func testDiskutilOperatorRevalidatesAddPartition() throws {
      let calls = CallLog()
      let operatorUnderTest = DiskutilMacOSVMTransferOperator(commands: { arguments in
        calls.append(arguments)
        return Data()
      })
      let forged: [(MacOSVMTransferPartitionPlanner.CreateCommand, MacOSVMTransferPartitionError)] =
        [
          (
            .init(wholeDisk: "disk0", precedingIdentifier: "disk1s6", sizeMB: 50_000),
            .invalidPrecedingIdentifier("disk1s6")
          ),
          (
            .init(wholeDisk: "disk0", precedingIdentifier: "disk0s6;id", sizeMB: 50_000),
            .invalidPrecedingIdentifier("disk0s6;id")
          ),
          (
            .init(wholeDisk: "disk0 ", precedingIdentifier: "disk0s6", sizeMB: 50_000),
            .invalidPhysicalStore("disk0 ")
          ),
          (
            .init(wholeDisk: "disk0", precedingIdentifier: "disk0s6", sizeMB: 60_000),
            .invalidSizeMB(60_000)
          ),
        ]
      for (command, expected) in forged {
        XCTAssertThrowsError(try operatorUnderTest.addPartition(command)) { error in
          XCTAssertEqual(error as? MacOSVMTransferPartitionError, expected)
        }
      }
      XCTAssertTrue(calls.all.isEmpty)

      try operatorUnderTest.addPartition(
        .init(wholeDisk: "disk0", precedingIdentifier: "disk0s6", sizeMB: 50_000))
      XCTAssertEqual(calls.all, [["addPartition", "disk0s6", "ExFAT", "VMXFER", "50000M"]])
    }

    func testDiskutilOperatorReadsTheRunningMacOSStoreAndContentFromHardwareOutput() throws {
      let fixtures = try XCTUnwrap(Bundle.module.url(forResource: "Fixtures", withExtension: nil))
        .appendingPathComponent("m1-pro-2026-09-28/converged-before")
      let operatorUnderTest = DiskutilMacOSVMTransferOperator(commands: { arguments in
        switch arguments {
        case ["info", "-plist", "/"]:
          return try Data(contentsOf: fixtures.appendingPathComponent("info-root.plist"))
        case ["info", "-plist", "disk0s2"]:
          return try Data(contentsOf: fixtures.appendingPathComponent("info/disk0s2.plist"))
        case ["info", "-plist", "disk0s5"]:
          return try Data(contentsOf: fixtures.appendingPathComponent("info/disk0s5.plist"))
        default:
          XCTFail("Unexpected diskutil call: \(arguments)")
          return Data()
        }
      })
      XCTAssertEqual(try operatorUnderTest.runningMacOSPhysicalStores(), ["disk0s2"])
      XCTAssertEqual(try operatorUnderTest.partitionContent(of: "disk0s2"), "Apple_APFS")
      XCTAssertEqual(try operatorUnderTest.partitionContent(of: "disk0s5"), "Linux Filesystem")
      XCTAssertThrowsError(try operatorUnderTest.partitionContent(of: "disk0s2;id"))
    }

    func testDiskutilOperatorNeverForceUnmountsWhenForceIsNotAllowed() {
      let calls = CallLog()
      let operatorUnderTest = DiskutilMacOSVMTransferOperator(commands: { arguments in
        calls.append(arguments)
        if arguments == ["unmount", "disk0s7"] {
          throw MacOSVMTransferPartitionError.diskutilFailed("busy")
        }
        XCTFail("Unexpected diskutil call: \(arguments)")
        return Data()
      })
      XCTAssertThrowsError(try operatorUnderTest.unmount("disk0s7", allowingForce: false)) {
        error in
        guard case .unmountFailed = error as? MacOSVMTransferPartitionError else {
          return XCTFail("Unexpected \(error)")
        }
      }
      XCTAssertEqual(calls.all, [["unmount", "disk0s7"]])
    }

    func testMountOwnerOnlyAnswersForTheSlicesOwnMountPoint() throws {
      var root = statfs()
      XCTAssertEqual(statfs("/", &root), 0)
      let rootDevice = withUnsafeBytes(of: root.f_mntfromname) { bytes in
        String(decoding: bytes.prefix(while: { $0 != 0 }), as: UTF8.self)
      }
      XCTAssertTrue(rootDevice.hasPrefix("/dev/"), rootDevice)
      XCTAssertEqual(
        DiskutilMacOSVMTransferOperator.mountOwner(
          "/", device: String(rootDevice.dropFirst("/dev/".count))), .root)
      XCTAssertEqual(DiskutilMacOSVMTransferOperator.mountOwner("/", device: "disk99s9"), .unknown)
      let directory = FileManager.default.temporaryDirectory.appendingPathComponent(
        "omarchy-vmxfer-mount-\(UUID().uuidString.lowercased())", isDirectory: true)
      try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: directory) }
      XCTAssertEqual(
        DiskutilMacOSVMTransferOperator.mountOwner(directory.path, device: "disk0s7"), .unknown)
      XCTAssertEqual(
        DiskutilMacOSVMTransferOperator.mountOwner(
          directory.appendingPathComponent("gone").path, device: "disk0s7"), .unknown)
    }

    func testDiskutilOperatorRefusesPartialOutput() throws {
      let partial = Data("<plist".utf8)
      func message(_ result: MacOSVMCommand.Result) -> String? {
        do {
          _ = try DiskutilMacOSVMTransferOperator.output(of: result, ["list", "-plist"])
          return nil
        } catch {
          return error.localizedDescription
        }
      }
      let truncated = try XCTUnwrap(
        message(
          MacOSVMCommand.Result(
            status: 0, exited: true, timedOut: false, output: partial, errorOutput: Data(),
            outputTruncated: true)))
      XCTAssertTrue(truncated.contains("diskutil list printed more than 16 MiB"), truncated)
      XCTAssertTrue(truncated.contains("cut short"), truncated)
      XCTAssertFalse(truncated.contains("timed out"), truncated)

      let timedOut = try XCTUnwrap(
        message(
          MacOSVMCommand.Result(
            status: 0, exited: true, timedOut: true, output: partial, errorOutput: Data())))
      XCTAssertTrue(timedOut.contains("diskutil list timed out"), timedOut)
      XCTAssertFalse(timedOut.contains("cut short"), timedOut)

      let complete = MacOSVMCommand.Result(
        status: 0, exited: true, timedOut: false, output: partial, errorOutput: Data())
      XCTAssertEqual(
        try DiskutilMacOSVMTransferOperator.output(of: complete, ["list", "-plist"]), partial)
    }

    func testMountOwnerDecisionNeedsMountPointDeviceAndOwner() {
      func owner(
        on: String = "/Volumes/VMXFER", from: String = "/dev/disk0s7", uid: uid_t,
        device: String = "disk0s7"
      ) -> MacOSVMTransferMountOwner {
        DiskutilMacOSVMTransferOperator.mountOwner(
          "/Volumes/VMXFER", device: device, mountedOn: on, mountedFrom: from, owner: uid)
      }
      XCTAssertEqual(owner(uid: 0), .root)
      XCTAssertEqual(owner(uid: 501), .user)
      XCTAssertEqual(owner(from: "/dev/disk4s1", uid: 0), .unknown)
      XCTAssertEqual(owner(from: "/dev/disk0s70", uid: 0), .unknown)
      XCTAssertEqual(owner(from: "/dev/disk0s7", uid: 0, device: ""), .unknown)
      XCTAssertEqual(owner(on: "/", uid: 0), .unknown)
    }

    func testManagerRefusesAnExistingVMXFERMountItCannotAttribute() {
      let existingMap = makeMap(freeAfterLastGB: 80, existingVMXFERIdentifier: "disk0s7")
      let disks = RecordingTransferDisks(
        initialMap: existingMap, updatedMap: existingMap, mountPointAfterCreation: nil,
        existingMountPoint: "/Volumes/VMXFER", mountOwner: .unknown)
      XCTAssertThrowsError(
        try MacOSVMTransferPartitionManager(disks: disks).ensure(physicalStore: "disk0s2")
      ) { error in
        guard case .unmountFailed = error as? MacOSVMTransferPartitionError else {
          return XCTFail("Unexpected \(error)")
        }
      }
      XCTAssertEqual(disks.ownerQueries, [["/Volumes/VMXFER", "disk0s7"]])
      XCTAssertTrue(disks.unmountForceAllowed.isEmpty)
      XCTAssertTrue(disks.addedCommands.isEmpty)
    }

    func testManagerNeverForceUnmountsASliceThatExistedBeforeCreation() {
      let before = mapWithCreatedVMXFER(after: mapWithGap(150 * gb), sizeBytes: 50 * gb)
      let renamedBefore = MacOSVMPartitionMap(
        wholeDisk: before.wholeDisk, diskBytes: before.diskBytes,
        entries: before.entries.map { entry in
          entry.deviceIdentifier == "disk0s7"
            ? MacOSVMPartitionMap.Entry(
              deviceIdentifier: "disk0s7", offsetBytes: entry.offsetBytes,
              sizeBytes: entry.sizeBytes, volumeName: "Owner data", fileSystemType: "exfat")
            : entry
        })
      let disks = RecordingTransferDisks(
        initialMap: renamedBefore, updatedMap: before,
        mountPointAfterCreation: "/Volumes/VMXFER", mountOwner: .user)
      XCTAssertThrowsError(
        try MacOSVMTransferPartitionManager(disks: disks).ensure(physicalStore: "disk0s2")
      ) { error in
        guard case .createdPartitionMismatch = error as? MacOSVMTransferPartitionError else {
          return XCTFail("Unexpected \(error)")
        }
      }
      XCTAssertEqual(disks.addedCommands.count, 1)
      XCTAssertTrue(disks.unmountForceAllowed.isEmpty)
    }

    func testDiskutilOperatorKeepsEveryCallWithinTheOverallDeadline() throws {
      final class Clock: @unchecked Sendable {
        let lock = NSLock()
        let start = ContinuousClock.now
        var elapsed: Duration = .zero
        var timeouts = [Duration]()
        var now: ContinuousClock.Instant { lock.withLock { start + elapsed } }
      }
      let clock = Clock()
      let unbounded = DiskutilMacOSVMTransferOperator(
        timedCommands: { _, timeout in
          clock.lock.withLock { clock.timeouts.append(timeout) }
          return try Self.plistData(["Content": "Apple_APFS"])
        },
        now: { clock.now })
      XCTAssertEqual(MacOSVMTransferPartitionPlanner.overallDeadline, .seconds(780))
      let disks = unbounded.bounded(by: MacOSVMTransferPartitionPlanner.overallDeadline)

      _ = try disks.partitionContent(of: "disk0s2")
      clock.lock.withLock { clock.elapsed = .seconds(700) }
      _ = try disks.partitionContent(of: "disk0s2")
      _ = try unbounded.partitionContent(of: "disk0s2")
      XCTAssertEqual(
        clock.lock.withLock { clock.timeouts }, [.seconds(600), .seconds(80), .seconds(600)])

      clock.lock.withLock { clock.elapsed = .seconds(780) }
      XCTAssertThrowsError(try disks.partitionContent(of: "disk0s2")) { error in
        XCTAssertEqual(
          error as? MacOSVMTransferPartitionFailure, DiskutilMacOSVMTransferOperator.tookTooLong)
        XCTAssertTrue(error.localizedDescription.hasPrefix("Preparing VMXFER took too long"))
      }
      XCTAssertEqual(clock.lock.withLock { clock.timeouts.count }, 3)
    }

    func testManagerUnmountsARootOwnedMountOfAnExistingVMXFER() throws {
      let existingMap = makeMap(freeAfterLastGB: 80, existingVMXFERIdentifier: "disk0s7")
      let rootMounted = RecordingTransferDisks(
        initialMap: existingMap, updatedMap: existingMap, mountPointAfterCreation: nil,
        existingMountPoint: "/Volumes/VMXFER", mountOwner: .root)
      _ = try MacOSVMTransferPartitionManager(disks: rootMounted).ensure(physicalStore: "disk0s2")
      XCTAssertEqual(rootMounted.unmountedIdentifiers, ["disk0s7"])
      XCTAssertEqual(rootMounted.unmountForceAllowed, [false])
      XCTAssertTrue(rootMounted.addedCommands.isEmpty)

      let userMounted = RecordingTransferDisks(
        initialMap: existingMap, updatedMap: existingMap, mountPointAfterCreation: nil,
        existingMountPoint: "/Volumes/VMXFER", mountOwner: .user)
      _ = try MacOSVMTransferPartitionManager(disks: userMounted).ensure(physicalStore: "disk0s2")
      XCTAssertTrue(userMounted.unmountedIdentifiers.isEmpty)
    }

    func testDiskutilOperatorReportsAFailedForceUnmountWhenInfoIsUnreadable() {
      let operatorUnderTest = DiskutilMacOSVMTransferOperator(commands: { arguments in
        switch arguments {
        case ["unmount", "disk0s7"], ["unmount", "force", "disk0s7"]:
          throw MacOSVMTransferPartitionError.diskutilFailed("busy")
        case ["info", "-plist", "disk0s7"]:
          throw MacOSVMTransferPartitionError.diskutilFailed("no answer")
        default:
          XCTFail("Unexpected diskutil call: \(arguments)")
          return Data()
        }
      })
      XCTAssertThrowsError(try operatorUnderTest.unmount("disk0s7", allowingForce: true))
    }

    private func callEndpoint(
      _ endpoint: ClosedEngineXPCServiceEndpoint, physicalStore: String,
      password: String = "owner-password"
    ) async throws -> MacOSVMTransferPartitionReply {
      let data: Data = try await withCheckedThrowingContinuation { continuation in
        endpoint.ensureMacOSVMTransferPartition(
          physicalStore: physicalStore, machineOwner: "owner", password: Data(password.utf8)
        ) { data, error in
          if let error {
            continuation.resume(throwing: error)
          } else if let data {
            continuation.resume(returning: data)
          } else {
            continuation.resume(throwing: EngineXPCSubmissionError.emptyResponse)
          }
        }
      }
      return try JSONDecoder().decode(MacOSVMTransferPartitionReply.self, from: data)
    }

    private func makeMap(
      wholeDisk: String = "disk0",
      freeAfterLastGB: UInt64,
      includeTrailingReserveSlack: Bool = false,
      existingVMXFERIdentifier: String? = nil,
      existingFileSystemType: String = "exfat",
      existingSizeGB: UInt64 = 50
    ) -> MacOSVMPartitionMap {
      var entries = [
        MacOSVMPartitionMap.Entry(
          deviceIdentifier: "\(wholeDisk)s1", offsetBytes: 20_480, sizeBytes: 500_000_000,
          volumeName: "iSCPreboot"),
        MacOSVMPartitionMap.Entry(
          deviceIdentifier: "\(wholeDisk)s2", offsetBytes: 500_020_480, sizeBytes: 300 * gb,
          volumeName: "Macintosh HD"),
        MacOSVMPartitionMap.Entry(
          deviceIdentifier: "\(wholeDisk)s6", offsetBytes: 300 * gb + 500_020_480,
          sizeBytes: 150 * gb, volumeName: "OMARCHY_ROOT"),
      ]
      var cursor = entries.last!.endBytes
      if let vmxfer = existingVMXFERIdentifier {
        entries.append(
          MacOSVMPartitionMap.Entry(
            deviceIdentifier: vmxfer, offsetBytes: cursor, sizeBytes: existingSizeGB * gb,
            volumeName: MacOSVMTransfer.volumeName, fileSystemType: existingFileSystemType))
        cursor += existingSizeGB * gb
      }
      let reserve: UInt64 =
        includeTrailingReserveSlack ? MacOSVMPartitionMap.trailingReserveBytes : 0
      return MacOSVMPartitionMap(
        wholeDisk: wholeDisk,
        diskBytes: cursor + freeAfterLastGB * gb + reserve,
        entries: entries)
    }

    private static func gapAfterMacOSMap(gb: UInt64) -> MacOSVMPartitionMap {
      MacOSVMPartitionMap(
        wholeDisk: "disk0", diskBytes: 1_000 * gb,
        entries: [
          MacOSVMPartitionMap.Entry(
            deviceIdentifier: "disk0s1", offsetBytes: 20_480, sizeBytes: 500_000_000,
            volumeName: "iSCPreboot"),
          MacOSVMPartitionMap.Entry(
            deviceIdentifier: "disk0s2", offsetBytes: 500_020_480, sizeBytes: 400 * gb,
            volumeName: "Macintosh HD"),
          MacOSVMPartitionMap.Entry(
            deviceIdentifier: "disk0s6", offsetBytes: 490 * gb, sizeBytes: 450 * gb,
            volumeName: "OMARCHY_ROOT"),
        ])
    }

    private func mapWithGap(_ gapBytes: UInt64) -> MacOSVMPartitionMap {
      let base = makeMap(freeAfterLastGB: 0)
      return MacOSVMPartitionMap(
        wholeDisk: base.wholeDisk,
        diskBytes: base.diskBytes + gapBytes + MacOSVMPartitionMap.trailingReserveBytes,
        entries: base.entries)
    }

    private func mapWithCreatedVMXFER(
      after before: MacOSVMPartitionMap, sizeBytes: UInt64, identifier: String = "disk0s7"
    ) -> MacOSVMPartitionMap {
      MacOSVMPartitionMap(
        wholeDisk: before.wholeDisk, diskBytes: before.diskBytes,
        entries: before.entries + [
          MacOSVMPartitionMap.Entry(
            deviceIdentifier: identifier, offsetBytes: before.entries.last!.endBytes,
            sizeBytes: sizeBytes, volumeName: MacOSVMTransfer.volumeName,
            fileSystemType: "exfat")
        ])
    }

    private func replacingVMXFER(
      in map: MacOSVMPartitionMap, sizeBytes: UInt64? = nil, fileSystemType: String?? = .none,
      offsetShift: UInt64 = 0
    ) -> MacOSVMPartitionMap {
      MacOSVMPartitionMap(
        wholeDisk: map.wholeDisk, diskBytes: map.diskBytes + offsetShift,
        entries: map.entries.map { entry in
          guard entry.volumeName == MacOSVMTransfer.volumeName else { return entry }
          return MacOSVMPartitionMap.Entry(
            deviceIdentifier: entry.deviceIdentifier,
            offsetBytes: entry.offsetBytes + offsetShift,
            sizeBytes: sizeBytes ?? entry.sizeBytes, volumeName: entry.volumeName,
            fileSystemType: fileSystemType ?? entry.fileSystemType)
        })
    }

    private static func listPlist(_ identifiers: [String]) throws -> Data {
      let sizes: [String: UInt64] = [
        "disk0s1": 500_000_000, "disk0s2": 300_000_000_000, "disk0s6": 50_000_000_000,
      ]
      return try plistData([
        "AllDisksAndPartitions": [
          [
            "DeviceIdentifier": "disk0",
            "Size": 1_000_000_000_000 as UInt64,
            "Partitions": identifiers.map { identifier -> [String: Any] in
              ["DeviceIdentifier": identifier, "Size": sizes[identifier] ?? 1_000_000_000]
            },
          ] as [String: Any]
        ]
      ])
    }

    private static func plistData(_ dictionary: [String: Any]) throws -> Data {
      try PropertyListSerialization.data(fromPropertyList: dictionary, format: .xml, options: 0)
    }
  }

  private final class CallLog: @unchecked Sendable {
    private let lock = NSLock()
    private var calls = [[String]]()

    func append(_ arguments: [String]) { lock.withLock { calls.append(arguments) } }
    var all: [[String]] { lock.withLock { calls } }
  }

  private final class RecordingTransferDisks: MacOSVMTransferDiskOperating, @unchecked Sendable {
    private let lock = NSLock()
    private let initialMap: MacOSVMPartitionMap
    private let updatedMap: MacOSVMPartitionMap
    private let mountPointAfterCreation: String?
    private let unmountError: (any Error)?
    private let existingMountPoint: String?
    private let mountOwner: MacOSVMTransferMountOwner
    private let runningStores: [String]
    private let contents: [String: String]
    private var hasCreated = false
    private(set) var addedCommands = [MacOSVMTransferPartitionPlanner.CreateCommand]()
    private(set) var unmountedIdentifiers = [String]()
    private(set) var unmountForceAllowed = [Bool]()

    init(
      initialMap: MacOSVMPartitionMap,
      updatedMap: MacOSVMPartitionMap,
      mountPointAfterCreation: String?,
      unmountError: (any Error)? = nil,
      existingMountPoint: String? = nil,
      mountOwner: MacOSVMTransferMountOwner = .root,
      runningStores: [String] = ["disk0s2"],
      contents: [String: String] = ["disk0s2": "Apple_APFS"]
    ) {
      self.runningStores = runningStores
      self.contents = contents
      self.initialMap = initialMap
      self.updatedMap = updatedMap
      self.mountPointAfterCreation = mountPointAfterCreation
      self.unmountError = unmountError
      self.existingMountPoint = existingMountPoint
      self.mountOwner = mountOwner
    }

    func partitionMap(forWholeDisk wholeDisk: String) throws -> MacOSVMPartitionMap {
      lock.withLock { hasCreated ? updatedMap : initialMap }
    }

    private(set) var boundedBy = [Duration]()

    func bounded(by overall: Duration) -> any MacOSVMTransferDiskOperating {
      lock.withLock { boundedBy.append(overall) }
      return self
    }

    func runningMacOSPhysicalStores() throws -> [String] { runningStores }

    func partitionContent(of identifier: String) throws -> String? { contents[identifier] }

    func addPartition(_ command: MacOSVMTransferPartitionPlanner.CreateCommand) throws {
      lock.withLock {
        addedCommands.append(command)
        hasCreated = true
      }
    }

    func mountPoint(of identifier: String) throws -> String? {
      lock.withLock { hasCreated ? mountPointAfterCreation : existingMountPoint }
    }

    private(set) var ownerQueries = [[String]]()

    func mountOwner(_ mountPoint: String, of identifier: String) -> MacOSVMTransferMountOwner {
      lock.withLock { ownerQueries.append([mountPoint, identifier]) }
      return mountOwner
    }

    func unmount(_ identifier: String, allowingForce: Bool) throws {
      lock.withLock { unmountForceAllowed.append(allowingForce) }
      if let unmountError { throw unmountError }
      lock.withLock { unmountedIdentifiers.append(identifier) }
    }
  }

  private struct UnusedHandoffExecutor: ImportedEngineHandoffExecuting {
    func execute(
      _ package: ImportedEngineHandoffPackage,
      authorization: MachineOwnerAuthorization,
      operation: EngineHandoffOperation
    ) async throws -> Data {
      Data()
    }
  }

  private struct UnusedCredentialValidator: MachineOwnerCredentialValidating {
    func validate(_ authorization: MachineOwnerAuthorization) throws {
      guard authorization.password == Data("owner-password".utf8) else {
        throw MachineOwnerAuthorizationError.invalidPassword
      }
    }
  }

  private struct UnusedTransferRemovalDisks: RemovalDiskOperating {
    func snapshot() throws -> RemovalSnapshot {
      RemovalSnapshot(
        disk: "disk0",
        devicePath: "/dev/disk0",
        diskSize: 1,
        macOSStoreUUID: "store",
        macOSContainerUUID: "container",
        partitions: [],
        containers: []
      )
    }
    func evidence(for installation: RemovalInstallation, disk: String) throws -> RemovalEvidence {
      throw RemovalFailure(message: "unused")
    }
    func startup(_ snapshot: RemovalSnapshot) throws -> RemovalStartup { .unknown }
    func setMacOSStartup(
      _ snapshot: RemovalSnapshot, nextOnly: Bool, authorization: MachineOwnerAuthorization
    ) throws {}
    func growLimit(_ macOS: RemovalPartition, disk: String) throws -> UInt64 { 0 }
    func deleteContainer(_ stub: RemovalPartition, disk: String) throws {}
    func erasePartition(_ partition: RemovalPartition, disk: String) throws {}
    func growContainer(
      _ macOS: RemovalPartition,
      expectedContainerUUID: String,
      expectedCeiling: UInt64?,
      disk: String
    ) throws {}
  }
#endif
