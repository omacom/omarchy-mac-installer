#if os(macOS)
  import Foundation
  import OmarchyInstallerUXCore
  import XCTest

  @testable import OmarchyAppleInstallerApp
  @testable import OmarchyAppleInstallerTrustCore

  final class Phase2LiveEnvironmentTests: XCTestCase {
    private static let gib: UInt64 = 1_073_741_824

    // MARK: - B3: Complete Existing Install Below macOS 26 Replacement Floor & Remnant Policies

    func testCompleteExistingInstallSmallerThanMacOS26FloorStillTriggersExistingInstallRefusal()
      throws
    {
      // Under macOS 26 (6 GB stub), the replacement floor is:
      //   5,999,951,872 + 524,288,000 + 2,147,483,648 + 34,359,738,368 = 43,031,461,888 bytes.
      // A complete 4-partition Omarchy install from an earlier 2.5 GB stub release whose total
      // extent is 40 GB (< 43,031,461,888) is omitted from `replace` candidates, yet MUST still
      // be reported in `existingInstalls(in:recognition:)` so installation refuses cleanly!
      let stubStart: UInt64 = 400 * Self.gib
      let isc = StoragePartition(
        identifier: "disk0s1",
        uuid: "11111111-1111-1111-1111-111111111111",
        contentType: "Apple_APFS_ISC",
        offsetBytes: 24_576,
        sizeBytes: 524_288_000
      )
      let macOS = StoragePartition(
        identifier: "disk0s2",
        uuid: "22222222-2222-2222-2222-222222222222",
        contentType: "Apple_APFS",
        offsetBytes: isc.endBytes,
        sizeBytes: stubStart - isc.endBytes
      )
      let stub = StoragePartition(
        identifier: "disk0s3",
        uuid: "33333333-3333-3333-3333-333333333333",
        contentType: "Apple_APFS",
        offsetBytes: stubStart,
        sizeBytes: FirmwareCatalog.defaultStubSizeBytes
      )
      let esp = StoragePartition(
        identifier: "disk0s4",
        uuid: "44444444-4444-4444-4444-444444444444",
        contentType: "EFI",
        offsetBytes: stub.endBytes,
        sizeBytes: 524_288_000,
        volumeName: "EFI - OMARC"
      )
      let boot = StoragePartition(
        identifier: "disk0s5",
        uuid: "55555555-5555-5555-5555-555555555555",
        contentType: "Linux Filesystem",
        offsetBytes: esp.endBytes,
        sizeBytes: 2 * Self.gib
      )
      // Total 4-partition span ≈ 40.0 GB < 43,031,461,888 bytes!
      let root = StoragePartition(
        identifier: "disk0s6",
        uuid: "66666666-6666-6666-6666-666666666666",
        contentType: "Linux Filesystem",
        offsetBytes: boot.endBytes,
        sizeBytes: 34_800_000_000
      )
      let recovery = StoragePartition(
        identifier: "disk0s7",
        uuid: "77777777-7777-7777-7777-777777777777",
        contentType: "Apple_APFS_Recovery",
        offsetBytes: root.endBytes,
        sizeBytes: 5_368_664_064
      )
      let diskSize = recovery.endBytes + 1_048_576
      let macOSContainer = StorageAPFSContainer(
        containerReference: "disk3",
        containerUUID: "A1111111-1111-1111-1111-111111111111",
        physicalStoreIdentifier: "disk0s2",
        physicalStoreUUID: macOS.uuid,
        capacityCeilingBytes: macOS.sizeBytes,
        capacityFreeBytes: 200 * Self.gib,
        volumes: [],
        osInstallations: [
          StorageAPFSOSInstallation(
            volumeGroupUUID: "B1111111-1111-1111-1111-111111111111",
            label: "Macintosh HD",
            isStub: false,
            version: "26.6.2",
            systemVolumeIdentifier: "disk3s1",
            dataVolumeIdentifier: "disk3s5"
          )
        ],
        resizeLimits: APFSResizeLimits(minimumPreferredSizeBytes: macOS.sizeBytes - 180 * Self.gib)
      )
      let stubContainer = StorageAPFSContainer(
        containerReference: "disk4",
        containerUUID: "A2222222-2222-2222-2222-222222222222",
        physicalStoreIdentifier: "disk0s3",
        physicalStoreUUID: stub.uuid,
        capacityCeilingBytes: stub.sizeBytes,
        capacityFreeBytes: 1_400_000_000,
        volumes: [],
        osInstallations: [
          StorageAPFSOSInstallation(
            volumeGroupUUID: "C1111111-1111-1111-1111-111111111111",
            label: "Omarchy",
            isStub: true,
            version: "13.5",
            systemVolumeIdentifier: "disk4s1",
            dataVolumeIdentifier: "disk4s2"
          )
        ]
      )
      let topology = StorageTopology(
        diskIdentifier: "disk0",
        diskSizeBytes: diskSize,
        isInternal: true,
        fileVaultEnabled: true,
        macOSContainerIdentifier: "disk3",
        macOSContainerUUID: macOSContainer.containerUUID,
        macOSPhysicalStoreIdentifier: "disk0s2",
        macOSPhysicalStoreUUID: macOS.uuid,
        macOSContainerSizeBytes: macOS.sizeBytes,
        macOSContainerCeilingBytes: macOS.sizeBytes,
        macOSContainerFreeBytes: 200 * Self.gib,
        macOSPhysicalStoreSizeBytes: macOS.sizeBytes,
        macOSResizeLimits: macOSContainer.resizeLimits!,
        partitions: [isc, macOS, stub, esp, boot, root, recovery],
        containers: [macOSContainer, stubContainer]
      )

      let m4Firmware = HostFirmwareProfile(
        deviceClass: "j616sap",
        chipID: 0x6040,
        systemFirmwareVersion: "mBoot-18000.161.10",
        macOSVersion: "26.6.2",
        sfrRestoreVersion: "25.7.83.0.0,0"
      )
      let macOS26Meta = InstallerPayloadMetadata(
        defaultOSName: "Omarchy",
        supportedFirmware: ["26.6.2"],
        partitions: InstallerPayloadMetadata.bundledDefault.partitions
      )

      let inspected = try NativeInstallPlanner().inspect(
        topology: topology,
        firmware: m4Firmware,
        metadata: macOS26Meta,
        requireFirmwareEligibility: true
      )
      // Verify the 40 GB install really was filtered out of `replace` candidates by the 43 GB floor:
      XCTAssertFalse(
        try XCTUnwrap(inspected.validated.inventory).candidates.contains { $0.kind == "replace" }
      )
      // Yet `LiveInstallerEnvironment.existingInstalls(in:recognition:)` STILL reports it!
      let existing = LiveInstallerEnvironment.existingInstalls(
        in: inspected.validated,
        recognition: inspected.recognition
      )
      XCTAssertEqual(existing.count, 1)
      XCTAssertEqual(existing[0].sourceIdentifier, "disk0s3")
    }

    func testBareStubAndPartialInstallProduceActionableRemovalRefusalOnWelcomeAndPreparePlan() {
      let stub = StoragePartition(
        identifier: "disk0s3",
        uuid: "33333333-3333-3333-3333-333333333333",
        contentType: "Apple_APFS",
        offsetBytes: 700_000_000_000,
        sizeBytes: FirmwareCatalog.defaultStubSizeBytes
      )
      let bareRecognition = StorageInstallRecognition.bareStub(
        partition: stub,
        volumeName: "Omarchy"
      )
      // Welcome keeps complete-install refusal separate from bare stub's dedicated blocking card,
      // while `preparePlan` (`includeIncompleteRemnants: true`) routes straight to Screen A2
      // (`existingInstallChoice`) with actionable Remove Omarchy guidance (never `.unclassified`).
      XCTAssertTrue(
        LiveInstallerEnvironment.existingInstalls(in: nil, recognition: bareRecognition).isEmpty
      )
      let barePrepareRefusal = LiveInstallerEnvironment.existingInstalls(
        in: nil,
        recognition: bareRecognition,
        includeIncompleteRemnants: true
      )
      XCTAssertEqual(barePrepareRefusal.count, 1)
      XCTAssertEqual(barePrepareRefusal[0].sourceIdentifier, "disk0s3")
      let bareReason = LiveInstallerEnvironment.incompleteInstallBlockingReason(
        for: bareRecognition)
      XCTAssertTrue(bareReason?.contains("Remove Omarchy") == true)
      XCTAssertTrue(bareReason?.contains("disk0s3") == true)

      let partialRecognition = StorageInstallRecognition.partialInstall(partitions: [stub])
      XCTAssertTrue(
        LiveInstallerEnvironment.existingInstalls(in: nil, recognition: partialRecognition).isEmpty
      )
      let partialPrepareRefusal = LiveInstallerEnvironment.existingInstalls(
        in: nil,
        recognition: partialRecognition,
        includeIncompleteRemnants: true
      )
      XCTAssertEqual(partialPrepareRefusal.count, 1)
      XCTAssertEqual(partialPrepareRefusal[0].sourceIdentifier, "disk0s3")
      let partialReason = LiveInstallerEnvironment.incompleteInstallBlockingReason(
        for: partialRecognition
      )
      XCTAssertTrue(partialReason?.contains("can’t clean up this partial layout yet") == true)
      XCTAssertFalse(partialReason?.contains("Choose Installation → Remove Omarchy") == true)

      let otherAPFS = StoragePartition(
        identifier: "disk0s4",
        uuid: "44444444-4444-4444-4444-444444444444",
        contentType: "Apple_APFS",
        offsetBytes: stub.offsetBytes + stub.sizeBytes,
        sizeBytes: 20_000_000_000
      )
      let stubAndOtherAPFSReason = LiveInstallerEnvironment.incompleteInstallBlockingReason(
        for: .partialInstall(partitions: [stub, otherAPFS])
      )
      XCTAssertTrue(stubAndOtherAPFSReason?.contains("Disk Utility") == true)
      XCTAssertFalse(
        stubAndOtherAPFSReason?.contains("Choose Installation → Remove Omarchy") == true
      )

      let espPartition = StoragePartition(
        identifier: "disk0s4",
        uuid: "44444444-4444-4444-4444-444444444444",
        contentType: "EFI",
        offsetBytes: stub.offsetBytes + stub.sizeBytes,
        sizeBytes: 500_000_000
      )
      let stubAndESPReason = LiveInstallerEnvironment.incompleteInstallBlockingReason(
        for: .partialInstall(partitions: [stub, espPartition])
      )
      XCTAssertTrue(stubAndESPReason?.contains("Choose Installation → Remove Omarchy") == true)

      let refusedByRemovalReason = LiveInstallerEnvironment.incompleteInstallBlockingReason(
        for: .partialInstall(partitions: [stub, espPartition]),
        removalCanAcceptLayout: false
      )
      XCTAssertTrue(refusedByRemovalReason?.contains("Disk Utility") == true)
      XCTAssertFalse(
        refusedByRemovalReason?.contains("Choose Installation → Remove Omarchy") == true
      )
    }

    func testPythonFallbackRefusesWhenAnyInventoryAffectingMetadataFieldDrifts() throws {
      // 1. With universal 6 GB stubs, M3 Air (`j613ap`) and M4 Pro (`j616sap`)
      //    resolve to the same 6 GB stub size under both bundled `["13.5", "14.8.3"]`
      //    and staged `["26.6.2"]` metadata, so Python fallback remains available
      //    when partition specs match.
      let m3Air = HostFirmwareProfile(
        deviceClass: "j613ap",
        chipID: 0x8122,
        systemFirmwareVersion: "mBoot-18000.161.10",
        macOSVersion: "26.6.2",
        sfrRestoreVersion: "25.7.83.0.0,0"
      )
      let macOS26OnlyMeta = InstallerPayloadMetadata(
        defaultOSName: "Omarchy",
        supportedFirmware: ["26.6.2"],
        partitions: InstallerPayloadMetadata.bundledDefault.partitions
      )
      XCTAssertNoThrow(
        try LiveInstallerEnvironment.validatePythonFallbackMetadataParity(
          firmware: m3Air,
          stagedMetadata: macOS26OnlyMeta
        )
      )
      let m4Pro = HostFirmwareProfile(
        deviceClass: "j616sap",
        chipID: 0x6040,
        systemFirmwareVersion: "mBoot-18000.161.10",
        macOSVersion: "26.6.2",
        sfrRestoreVersion: "25.7.83.0.0,0"
      )
      XCTAssertNoThrow(
        try LiveInstallerEnvironment.validatePythonFallbackMetadataParity(
          firmware: m4Pro,
          stagedMetadata: macOS26OnlyMeta
        )
      )

      // 2. M1 Pro (`j314sap`): same 6 GB universal stub, but staged Root partition grew by +2 GiB
      //    -> changes candidate eligibility and MUST refuse fallback!
      let m1Pro = HostFirmwareProfile(
        deviceClass: "j314sap",
        chipID: 0x6000,
        systemFirmwareVersion: "mBoot-18000.161.10",
        macOSVersion: "26.6.2",
        sfrRestoreVersion: "25.7.83.0.0,0"
      )
      let largerRootPartitions = InstallerPayloadMetadata.bundledDefault.partitions.map { spec in
        spec.expand
          ? InstallerPayloadMetadata.PartitionSpec(
            name: spec.name,
            type: spec.type,
            sizeBytes: spec.sizeBytes + 2 * 1_073_741_824,
            expand: spec.expand
          )
          : spec
      }
      let largerRootMeta = InstallerPayloadMetadata(
        defaultOSName: "Omarchy",
        supportedFirmware: ["13.5", "14.8.3", "26.6.2"],
        partitions: largerRootPartitions
      )
      XCTAssertThrowsError(
        try LiveInstallerEnvironment.validatePythonFallbackMetadataParity(
          firmware: m1Pro,
          stagedMetadata: largerRootMeta
        )
      ) { error in
        guard case NativePlanningError.metadataDriftOnFallback(let detail) = error else {
          return XCTFail("Expected metadataDriftOnFallback, got \(error)")
        }
        XCTAssertTrue(detail.contains("minimumOSBytes"))
      }

      // 3. Same stub and minimum size, but `isExpandable` flipped (changes recommendedOSBytes)
      //    or `defaultOSName` changed -> MUST refuse fallback!
      let nonExpandableMeta = InstallerPayloadMetadata(
        defaultOSName: "Omarchy",
        supportedFirmware: ["13.5", "14.8.3"],
        partitions: InstallerPayloadMetadata.bundledDefault.partitions.map {
          InstallerPayloadMetadata.PartitionSpec(
            name: $0.name, type: $0.type, sizeBytes: $0.sizeBytes, expand: false
          )
        }
      )
      XCTAssertThrowsError(
        try LiveInstallerEnvironment.validatePythonFallbackMetadataParity(
          firmware: m1Pro,
          stagedMetadata: nonExpandableMeta
        )
      ) { error in
        guard case NativePlanningError.metadataDriftOnFallback(let detail) = error else {
          return XCTFail("Expected metadataDriftOnFallback, got \(error)")
        }
        XCTAssertTrue(detail.contains("recommendedOSBytes"))
      }

      let renamedOSMeta = InstallerPayloadMetadata(
        defaultOSName: "Omarchy Next",
        supportedFirmware: ["13.5", "14.8.3"],
        partitions: InstallerPayloadMetadata.bundledDefault.partitions
      )
      XCTAssertThrowsError(
        try LiveInstallerEnvironment.validatePythonFallbackMetadataParity(
          firmware: m1Pro,
          stagedMetadata: renamedOSMeta
        )
      ) { error in
        guard case NativePlanningError.metadataDriftOnFallback(let detail) = error else {
          return XCTFail("Expected metadataDriftOnFallback, got \(error)")
        }
        XCTAssertTrue(detail.contains("defaultOSName"))
      }

      // 4. M1 Pro (`j314sap`) with matching stub, partition sizes, expandability, and name -> allowed!
      let matchingEdgeMeta = InstallerPayloadMetadata(
        defaultOSName: "Omarchy",
        supportedFirmware: ["13.5", "14.8.3", "26.6.2"],
        partitions: InstallerPayloadMetadata.bundledDefault.partitions
      )
      XCTAssertNoThrow(
        try LiveInstallerEnvironment.validatePythonFallbackMetadataParity(
          firmware: m1Pro,
          stagedMetadata: matchingEdgeMeta
        )
      )
    }

    func testWelcomeAndPlanNoGuardFloorsApplyPerContainerAndRejectUnprobedResizeCandidate() throws {
      let isc = StoragePartition(
        identifier: "disk0s1",
        uuid: "11111111-1111-1111-1111-111111111111",
        contentType: "Apple_APFS_ISC",
        offsetBytes: 24_576,
        sizeBytes: 524_288_000
      )
      // Container A (`disk0s2`): 400 GB, preferred min 200 GB, but NoGuard min 390 GB
      // -> only 10 GB shrinkable (cannot fit 40 GB Omarchy!).
      let storeA = StoragePartition(
        identifier: "disk0s2",
        uuid: "22222222-2222-2222-2222-222222222222",
        contentType: "Apple_APFS",
        offsetBytes: isc.endBytes,
        sizeBytes: 400_000_000_000
      )
      // Container B (`disk0s3`): 300 GB, preferred min 120 GB, NoGuard min 110 GB
      // -> 180 GB shrinkable (MUST stay eligible and NOT be penalized by Container A's NoGuard!).
      let storeB = StoragePartition(
        identifier: "disk0s3",
        uuid: "33333333-3333-3333-3333-333333333333",
        contentType: "Apple_APFS",
        offsetBytes: storeA.endBytes,
        sizeBytes: 300_000_000_000
      )
      let recovery = StoragePartition(
        identifier: "disk0s4",
        uuid: "44444444-4444-4444-4444-444444444444",
        contentType: "Apple_APFS_Recovery",
        offsetBytes: storeB.endBytes,
        sizeBytes: 5_368_664_064
      )
      let diskSize = recovery.endBytes
      let limitsA = APFSResizeLimits(
        minimumPreferredSizeBytes: 200_000_000_000,
        minimumNoGuardSizeBytes: 390_000_000_000,
        currentSizeBytes: storeA.sizeBytes,
        maximumSizeBytes: storeA.sizeBytes
      )
      let limitsB = APFSResizeLimits(
        minimumPreferredSizeBytes: 120_000_000_000,
        minimumNoGuardSizeBytes: 110_000_000_000,
        currentSizeBytes: storeB.sizeBytes,
        maximumSizeBytes: storeB.sizeBytes
      )
      let containerA = StorageAPFSContainer(
        containerReference: "disk3",
        containerUUID: "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA",
        physicalStoreIdentifier: "disk0s2",
        physicalStoreUUID: storeA.uuid,
        capacityCeilingBytes: storeA.sizeBytes,
        capacityFreeBytes: 220_000_000_000,
        volumes: [],
        osInstallations: [
          StorageAPFSOSInstallation(
            volumeGroupUUID: "BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB",
            label: "Macintosh HD",
            isStub: false,
            version: "15.6",
            systemVolumeIdentifier: "disk3s1",
            dataVolumeIdentifier: "disk3s5"
          )
        ],
        resizeLimits: limitsA
      )
      let containerB = StorageAPFSContainer(
        containerReference: "disk4",
        containerUUID: "CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC",
        physicalStoreIdentifier: "disk0s3",
        physicalStoreUUID: storeB.uuid,
        capacityCeilingBytes: storeB.sizeBytes,
        capacityFreeBytes: 190_000_000_000,
        volumes: [],
        osInstallations: [],
        resizeLimits: limitsB
      )
      let multiTopology = StorageTopology(
        diskIdentifier: "disk0",
        deviceTreePath: "IODeviceTree:/arm-io/ans",
        diskSizeBytes: diskSize,
        contentScheme: "GUID_partition_scheme",
        isInternal: true,
        isPhysical: true,
        fileVaultEnabled: true,
        macOSContainerIdentifier: "disk3",
        macOSContainerUUID: containerA.containerUUID,
        macOSPhysicalStoreIdentifier: "disk0s2",
        macOSPhysicalStoreUUID: storeA.uuid,
        macOSContainerSizeBytes: storeA.sizeBytes,
        macOSContainerCeilingBytes: storeA.sizeBytes,
        macOSContainerFreeBytes: containerA.capacityFreeBytes,
        macOSPhysicalStoreSizeBytes: storeA.sizeBytes,
        macOSResizeLimits: limitsA,
        partitions: [isc, storeA, storeB, recovery],
        containers: [containerA, containerB]
      )
      let firmware = HostFirmwareProfile(
        deviceClass: "j314sap",
        chipID: 0x6000,
        systemFirmwareVersion: "iBoot-10151.140.19",
        macOSVersion: "15.6",
        sfrRestoreVersion: "23.10.220.0.0,0"
      )
      let inspected = try NativeInstallPlanner().inspect(
        topology: multiTopology,
        firmware: firmware
      )
      let inventory = try XCTUnwrap(inspected.validated.inventory)
      let floors = try NativeInstallPlanner().perContainerNoGuardAdditionalFloors(
        for: multiTopology,
        inventory: inventory
      )
      XCTAssertGreaterThan(floors["disk0s2"] ?? 0, 100_000_000_000)
      XCTAssertNil(floors["disk0s3"])

      // Container B (`disk0s3`) wins cleanly even though Container A is blocked by NoGuard!
      // 300 GB - (110 GB used + 38 GB macOS reserve) = 152 GB; minus 5% drift margin = 144.4 GB.
      let rec = try InstallerAllocationRecommendation(
        inventory: inventory,
        additionalMinimumContainerBytesBySource: floors
      )
      XCTAssertEqual(rec.candidate.sourceIdentifier, "disk0s3")
      XCTAssertEqual(rec.maximumBytes, 144_399_400_960)

      // Welcome `spaceCheck` applies per-container NoGuard too!
      let host = AppleSiliconHostInspection(
        identity: AppleMacIdentity(
          model: "MacBookPro18,3", chip: "Apple M1 Pro", deviceIdentifier: "apple,j314s"
        ),
        eligibility: .requiresSignedCatalog,
        macOSVersion: "Version 15.6",
        powerSource: .ac,
        fileVaultEnabled: true,
        storage: multiTopology.apfsStorageInspection
      )
      let welcomeSpace = LiveInstallerEnvironment.spaceCheck(
        engine: inspected.validated,
        host: host,
        topology: multiTopology
      )
      guard case .fits(let welcomeMax) = welcomeSpace else {
        return XCTFail(
          "Expected Welcome .fits via Container B, got \(String(describing: welcomeSpace))")
      }
      XCTAssertEqual(welcomeMax, rec.maximumBytes)

      // Single-container high NoGuard triggers Welcome `.shortfall(.insufficientSpace)`!
      let singleRecovery = StoragePartition(
        identifier: "disk0s3",
        uuid: "44444444-4444-4444-4444-444444444444",
        contentType: "Apple_APFS_Recovery",
        offsetBytes: storeA.endBytes,
        sizeBytes: 5_368_664_064
      )
      let singleConstrainedTopology = StorageTopology(
        diskIdentifier: "disk0",
        deviceTreePath: "IODeviceTree:/arm-io/ans",
        diskSizeBytes: singleRecovery.endBytes,
        contentScheme: "GUID_partition_scheme",
        isInternal: true,
        isPhysical: true,
        fileVaultEnabled: true,
        macOSContainerIdentifier: "disk3",
        macOSContainerUUID: containerA.containerUUID,
        macOSPhysicalStoreIdentifier: "disk0s2",
        macOSPhysicalStoreUUID: storeA.uuid,
        macOSContainerSizeBytes: storeA.sizeBytes,
        macOSContainerCeilingBytes: storeA.sizeBytes,
        macOSContainerFreeBytes: containerA.capacityFreeBytes,
        macOSPhysicalStoreSizeBytes: storeA.sizeBytes,
        macOSResizeLimits: limitsA,
        partitions: [isc, storeA, singleRecovery],
        containers: [containerA]
      )
      let singleInspected = try NativeInstallPlanner().inspect(
        topology: singleConstrainedTopology,
        firmware: firmware
      )
      let singleWelcome = LiveInstallerEnvironment.spaceCheck(
        engine: singleInspected.validated,
        host: host,
        topology: singleConstrainedTopology
      )
      guard case .shortfall(.insufficientSpace) = singleWelcome else {
        return XCTFail(
          "Expected Welcome .shortfall(.insufficientSpace), got \(String(describing: singleWelcome))"
        )
      }

      // Unprobed selectable resize candidate MUST fail closed (`metricsInvalid` / `inconsistentResizeMetrics`)!
      let unprobedContainerB = StorageAPFSContainer(
        containerReference: containerB.containerReference,
        containerUUID: containerB.containerUUID,
        physicalStoreIdentifier: containerB.physicalStoreIdentifier,
        physicalStoreUUID: containerB.physicalStoreUUID,
        capacityCeilingBytes: containerB.capacityCeilingBytes,
        capacityFreeBytes: containerB.capacityFreeBytes,
        volumes: [],
        osInstallations: [],
        resizeLimits: nil
      )
      let unprobedTopology = StorageTopology(
        diskIdentifier: "disk0",
        deviceTreePath: "IODeviceTree:/arm-io/ans",
        diskSizeBytes: diskSize,
        contentScheme: "GUID_partition_scheme",
        isInternal: true,
        isPhysical: true,
        fileVaultEnabled: true,
        macOSContainerIdentifier: "disk3",
        macOSContainerUUID: containerA.containerUUID,
        macOSPhysicalStoreIdentifier: "disk0s2",
        macOSPhysicalStoreUUID: storeA.uuid,
        macOSContainerSizeBytes: storeA.sizeBytes,
        macOSContainerCeilingBytes: storeA.sizeBytes,
        macOSContainerFreeBytes: containerA.capacityFreeBytes,
        macOSPhysicalStoreSizeBytes: storeA.sizeBytes,
        macOSResizeLimits: limitsA,
        partitions: [isc, storeA, storeB, recovery],
        containers: [containerA, unprobedContainerB]
      )
      XCTAssertThrowsError(
        try NativeInstallPlanner().perContainerNoGuardAdditionalFloors(
          for: unprobedTopology,
          inventory: inventory
        )
      ) { error in
        guard case NativePlanningError.inconsistentResizeMetrics = error else {
          return XCTFail("Expected inconsistentResizeMetrics, got \(error)")
        }
      }
      let unprobedWelcome = LiveInstallerEnvironment.spaceCheck(
        engine: inspected.validated,
        host: host,
        topology: unprobedTopology
      )
      guard case .metricsInvalid = unprobedWelcome else {
        return XCTFail(
          "Expected Welcome .metricsInvalid, got \(String(describing: unprobedWelcome))")
      }

      // Contradictory `CurrentSize` or `ContainerCurrentSize` (e.g. 299 GB on a 300 GB container)
      // on a Python-fallback resize candidate MUST also fail closed in
      // `perContainerNoGuardAdditionalFloors` and Welcome `spaceCheck`!
      for badLimits in [
        APFSResizeLimits(
          minimumPreferredSizeBytes: 120_000_000_000,
          minimumNoGuardSizeBytes: 110_000_000_000,
          currentSizeBytes: 299_000_000_000,
          containerCurrentSizeBytes: storeB.sizeBytes,
          maximumSizeBytes: storeB.sizeBytes
        ),
        APFSResizeLimits(
          minimumPreferredSizeBytes: 120_000_000_000,
          minimumNoGuardSizeBytes: 110_000_000_000,
          currentSizeBytes: storeB.sizeBytes,
          containerCurrentSizeBytes: 299_000_000_000,
          maximumSizeBytes: storeB.sizeBytes
        ),
      ] {
        let badContainerB = StorageAPFSContainer(
          containerReference: containerB.containerReference,
          containerUUID: containerB.containerUUID,
          physicalStoreIdentifier: containerB.physicalStoreIdentifier,
          physicalStoreUUID: containerB.physicalStoreUUID,
          capacityCeilingBytes: containerB.capacityCeilingBytes,
          capacityFreeBytes: containerB.capacityFreeBytes,
          volumes: [],
          osInstallations: [],
          resizeLimits: badLimits
        )
        let badTopology = StorageTopology(
          diskIdentifier: "disk0",
          deviceTreePath: "IODeviceTree:/arm-io/ans",
          diskSizeBytes: diskSize,
          contentScheme: "GUID_partition_scheme",
          isInternal: true,
          isPhysical: true,
          fileVaultEnabled: true,
          macOSContainerIdentifier: "disk3",
          macOSContainerUUID: containerA.containerUUID,
          macOSPhysicalStoreIdentifier: "disk0s2",
          macOSPhysicalStoreUUID: storeA.uuid,
          macOSContainerSizeBytes: storeA.sizeBytes,
          macOSContainerCeilingBytes: storeA.sizeBytes,
          macOSContainerFreeBytes: containerA.capacityFreeBytes,
          macOSPhysicalStoreSizeBytes: storeA.sizeBytes,
          macOSResizeLimits: limitsA,
          partitions: [isc, storeA, storeB, recovery],
          containers: [containerA, badContainerB]
        )
        XCTAssertThrowsError(
          try NativeInstallPlanner().perContainerNoGuardAdditionalFloors(
            for: badTopology,
            inventory: inventory
          )
        ) { error in
          guard case NativePlanningError.inconsistentResizeMetrics = error else {
            return XCTFail("Expected inconsistentResizeMetrics, got \(error)")
          }
        }
        let badWelcome = LiveInstallerEnvironment.spaceCheck(
          engine: inspected.validated,
          host: host,
          topology: badTopology
        )
        guard case .metricsInvalid = badWelcome else {
          return XCTFail("Expected Welcome .metricsInvalid, got \(String(describing: badWelcome))")
        }
      }
    }

    // MARK: - B4: Native Firmware & Resize Diagnostics Map to Existing PlainLanguage Cards

    func testNativeFirmwareAndResizeErrorsRenderDedicatedPlainLanguageCards() throws {
      let fwNotice = try XCTUnwrap(
        NativeInstallPlanner.engineFailureNotice(
          for: FirmwareEligibilityError.systemFirmwareOlderThanMacOS("26.6.2")
        )
      )
      XCTAssertEqual(fwNotice.reason, .macOSUpdateRequired)
      let fwDisplay = PlainLanguage.failure(for: EngineXPCSubmissionError.engineFailed(fwNotice))
      XCTAssertEqual(fwDisplay.headline, "Update macOS to install Omarchy")
      XCTAssertTrue(fwDisplay.plainDetail.contains("macOS 26.6.2"))
      XCTAssertTrue(fwDisplay.remedy?.contains("26.6.2") == true)

      for error in [
        NativePlanningError.inconsistentResizeMetrics("mismatch") as any Error,
        AppleSiliconHostInspectionError.inconsistentResizeMetrics("malformed") as any Error,
      ] {
        let resizeNotice = try XCTUnwrap(NativeInstallPlanner.engineFailureNotice(for: error))
        XCTAssertEqual(resizeNotice.reason, .inconsistentMacOSResizeMetrics)
        let resizeDisplay = PlainLanguage.failure(
          for: EngineXPCSubmissionError.engineFailed(resizeNotice)
        )
        XCTAssertEqual(resizeDisplay.headline, "macOS storage resize metrics couldn’t be verified")
        XCTAssertTrue(resizeDisplay.remedy?.contains("Remove Omarchy") == true)
      }

      let driftNotice = try XCTUnwrap(
        NativeInstallPlanner.engineFailureNotice(
          for: NativePlanningError.metadataDriftOnFallback(detail: "stubSize drift")
        )
      )
      XCTAssertTrue(driftNotice.diskUnchanged)
      XCTAssertTrue(driftNotice.summary.contains("metadata drift"))

      let deniedNotice = try XCTUnwrap(
        NativeInstallPlanner.engineFailureNotice(
          for: NativePlanningError.unreadableOSContainerPermissionDenied(
            partitionIdentifier: "disk0s3"
          )
        )
      )
      XCTAssertTrue(deniedNotice.diskUnchanged)
      XCTAssertTrue(deniedNotice.summary.contains("disk0s3"))

      let unmountedNotice = try XCTUnwrap(
        NativeInstallPlanner.engineFailureNotice(
          for: NativePlanningError.unverifiedUnmountedOSContainer(
            partitionIdentifier: "disk0s3"
          )
        )
      )
      XCTAssertTrue(unmountedNotice.diskUnchanged)
      XCTAssertTrue(unmountedNotice.summary.contains("unmounted"))
      XCTAssertTrue(unmountedNotice.summary.contains("disk0s3"))
    }

    func testDisplayPrioritizesIncompleteInstallReasonOverRawEngineFailure() throws {
      let stubPart = StoragePartition(
        identifier: "disk0s3",
        uuid: "33333333-3333-3333-3333-333333333333",
        contentType: "Apple_APFS",
        offsetBytes: 400 * Self.gib,
        sizeBytes: FirmwareCatalog.defaultStubSizeBytes
      )
      let storage = APFSStorageInspection(
        containerIdentifier: "disk3",
        physicalStoreIdentifier: "disk0s2",
        isInternal: true,
        containerSizeBytes: 500 * Self.gib,
        containerFreeBytes: 300 * Self.gib,
        minimumPreferredSizeBytes: 200 * Self.gib,
        physicalStoreSizeBytes: 500 * Self.gib,
        containerCeilingBytes: 500 * Self.gib
      )
      let eligibleHost = AppleSiliconHostInspection(
        identity: AppleMacIdentity(
          model: "MacBookPro18,3",
          chip: "Apple M1 Pro",
          deviceIdentifier: "apple,j314s"
        ),
        eligibility: .requiresSignedCatalog,
        macOSVersion: "Version 15.6",
        powerSource: .ac,
        fileVaultEnabled: true,
        storage: storage
      )
      let rawEngineFailure =
        "The disk compatibility check failed. Installation is unavailable. Details: unverifiedUnmountedOSContainer(partitionIdentifier: \"disk0s3\")"
      let expectedIncomplete = try XCTUnwrap(
        LiveInstallerEnvironment.incompleteInstallBlockingReason(
          for: .partialInstall(partitions: [stubPart])
        )
      )

      // 1. Both incompleteReason and raw engineFailure present -> incompleteReason wins.
      let partialDisplay = LiveInstallerEnvironment.display(
        host: eligibleHost,
        topology: nil,
        recognition: .partialInstall(partitions: [stubPart]),
        engine: nil,
        engineFailure: rawEngineFailure,
        unsupportedModel: nil
      )
      XCTAssertFalse(partialDisplay.supported)
      XCTAssertEqual(partialDisplay.blockingReason, expectedIncomplete)

      // 2. Clean recognition with raw engineFailure -> engineFailure still shown.
      let cleanFailureDisplay = LiveInstallerEnvironment.display(
        host: eligibleHost,
        topology: nil,
        recognition: .clean,
        engine: nil,
        engineFailure: rawEngineFailure,
        unsupportedModel: nil
      )
      XCTAssertFalse(cleanFailureDisplay.supported)
      XCTAssertEqual(cleanFailureDisplay.blockingReason, rawEngineFailure)

      // 3. Host eligibility .blocked still takes precedence over both.
      let blockedHost = AppleSiliconHostInspection(
        identity: eligibleHost.identity,
        eligibility: .blocked(reason: "This Mac isn’t supported."),
        macOSVersion: eligibleHost.macOSVersion,
        powerSource: eligibleHost.powerSource,
        fileVaultEnabled: eligibleHost.fileVaultEnabled,
        storage: storage
      )
      let blockedDisplay = LiveInstallerEnvironment.display(
        host: blockedHost,
        topology: nil,
        recognition: .partialInstall(partitions: [stubPart]),
        engine: nil,
        engineFailure: rawEngineFailure,
        unsupportedModel: nil
      )
      XCTAssertFalse(blockedDisplay.supported)
      XCTAssertEqual(blockedDisplay.blockingReason, "This Mac isn’t supported.")

      // 4. Real topology with a half-made 4-volume Omarchy stub plus another
      //    leftover APFS partition: Welcome must NOT send the user to Remove
      //    because `RemovalLayout.recognize` refuses the foreign APFS partition.
      let isc = StoragePartition(
        identifier: "disk0s1",
        uuid: "11111111-1111-4111-8111-111111111111",
        contentType: "Apple_APFS_ISC",
        offsetBytes: 24_576,
        sizeBytes: 524_288_000
      )
      let macOSPart = StoragePartition(
        identifier: "disk0s2",
        uuid: "22222222-2222-4222-8222-222222222222",
        contentType: "Apple_APFS",
        offsetBytes: isc.endBytes,
        sizeBytes: 500 * Self.gib
      )
      let halfStub = StoragePartition(
        identifier: "disk0s3",
        uuid: "33333333-3333-4333-8333-333333333333",
        contentType: "Apple_APFS",
        offsetBytes: macOSPart.endBytes,
        sizeBytes: FirmwareCatalog.macOS26StubSizeBytes
      )
      let extraAPFS = StoragePartition(
        identifier: "disk0s4",
        uuid: "44444444-4444-4444-8444-444444444444",
        contentType: "Apple_APFS",
        offsetBytes: halfStub.endBytes,
        sizeBytes: 20 * Self.gib
      )
      let recoveryPart = StoragePartition(
        identifier: "disk0s5",
        uuid: "55555555-5555-4555-8555-555555555555",
        contentType: "Apple_APFS_Recovery",
        offsetBytes: 994_000_000_000,
        sizeBytes: 5_368_664_064
      )
      let macOSContainer = StorageAPFSContainer(
        containerReference: "disk3",
        containerUUID: "CCCCCCCC-CCCC-4CCC-8CCC-CCCCCCCCCCCC",
        physicalStoreIdentifier: macOSPart.identifier,
        physicalStoreUUID: macOSPart.uuid,
        capacityCeilingBytes: macOSPart.sizeBytes,
        capacityFreeBytes: 300 * Self.gib,
        volumes: [
          StorageAPFSVolume(
            identifier: "disk3s1",
            uuid: "D1111111-1111-4111-8111-111111111111",
            name: "Macintosh HD",
            roles: ["System"],
            volumeGroupUUID: "E1111111-1111-4111-8111-111111111111"
          ),
          StorageAPFSVolume(
            identifier: "disk3s5",
            uuid: "D2222222-2222-4222-8222-222222222222",
            name: "Data",
            roles: ["Data"],
            volumeGroupUUID: "E1111111-1111-4111-8111-111111111111"
          ),
        ]
      )
      let halfStubContainer = StorageAPFSContainer(
        containerReference: "disk4",
        containerUUID: "66666666-6666-4666-8666-666666666666",
        physicalStoreIdentifier: halfStub.identifier,
        physicalStoreUUID: halfStub.uuid,
        capacityCeilingBytes: halfStub.sizeBytes,
        capacityFreeBytes: halfStub.sizeBytes - 20_000_000,
        volumes: [
          StorageAPFSVolume(
            identifier: "disk4s1",
            uuid: "71111111-1111-4111-8111-111111111111",
            name: "Omarchy",
            roles: ["System"],
            volumeGroupUUID: "77777777-7777-4777-8777-777777777777"
          ),
          StorageAPFSVolume(
            identifier: "disk4s2",
            uuid: "72222222-2222-4222-8222-222222222222",
            name: "Omarchy - Data",
            roles: ["Data"],
            volumeGroupUUID: "77777777-7777-4777-8777-777777777777"
          ),
          StorageAPFSVolume(
            identifier: "disk4s3",
            uuid: "73333333-3333-4333-8333-333333333333",
            name: "Preboot",
            roles: ["Preboot"]
          ),
          StorageAPFSVolume(
            identifier: "disk4s4",
            uuid: "74444444-4444-4444-8444-444444444444",
            name: "Recovery",
            roles: ["Recovery"]
          ),
        ],
        osInstallations: [
          StorageAPFSOSInstallation(
            volumeGroupUUID: "77777777-7777-4777-8777-777777777777",
            label: "Omarchy",
            isStub: false,
            version: nil,
            systemVolumeIdentifier: "disk4s1",
            dataVolumeIdentifier: "disk4s2",
            inspectionState: .unreadablePermissionDenied
          )
        ]
      )
      let extraAPFSContainer = StorageAPFSContainer(
        containerReference: "disk5",
        containerUUID: "88888888-8888-4888-8888-888888888888",
        physicalStoreIdentifier: extraAPFS.identifier,
        physicalStoreUUID: extraAPFS.uuid,
        capacityCeilingBytes: extraAPFS.sizeBytes,
        capacityFreeBytes: extraAPFS.sizeBytes - 10_000_000,
        volumes: [
          StorageAPFSVolume(
            identifier: "disk5s1",
            uuid: "81111111-1111-4111-8111-111111111111",
            name: "Scratch",
            roles: []
          )
        ]
      )
      func makeTestTopology(
        middle: [StoragePartition],
        extraContainers: [StorageAPFSContainer],
        recovery: StoragePartition = recoveryPart
      ) -> StorageTopology {
        StorageTopology(
          diskIdentifier: "disk0",
          deviceTreePath: "IODeviceTree:/arm-io/ans",
          diskSizeBytes: 1_000_000_000_000,
          isInternal: true,
          fileVaultEnabled: true,
          macOSContainerIdentifier: macOSContainer.containerReference,
          macOSContainerUUID: macOSContainer.containerUUID,
          macOSPhysicalStoreIdentifier: macOSPart.identifier,
          macOSPhysicalStoreUUID: macOSPart.uuid,
          macOSContainerSizeBytes: macOSPart.sizeBytes,
          macOSContainerCeilingBytes: macOSPart.sizeBytes,
          macOSContainerFreeBytes: 300 * Self.gib,
          macOSPhysicalStoreSizeBytes: macOSPart.sizeBytes,
          macOSResizeLimits: APFSResizeLimits(minimumPreferredSizeBytes: 200 * Self.gib),
          partitions: [isc, macOSPart] + middle + [recovery],
          containers: [macOSContainer] + extraContainers
        )
      }
      let halfStubPlusExtraTopology = makeTestTopology(
        middle: [halfStub, extraAPFS],
        extraContainers: [halfStubContainer, extraAPFSContainer]
      )
      XCTAssertFalse(halfStubPlusExtraTopology.removalCanAcceptIncompleteLayout)
      let halfStubPlusExtraDisplay = LiveInstallerEnvironment.display(
        host: eligibleHost,
        topology: halfStubPlusExtraTopology,
        recognition: nil,
        engine: nil,
        engineFailure: rawEngineFailure,
        unsupportedModel: nil
      )
      XCTAssertFalse(halfStubPlusExtraDisplay.supported)
      XCTAssertTrue(halfStubPlusExtraDisplay.blockingReason?.contains("Disk Utility") == true)
      XCTAssertFalse(
        halfStubPlusExtraDisplay.blockingReason?.contains("Choose Installation → Remove Omarchy")
          == true
      )

      // 5. Real topology with a bare stub + EFI (Remove refuses bare stub + EFI
      //    as foreign): Welcome must NOT send the user to Remove either.
      let bareStubContainer = StorageAPFSContainer(
        containerReference: "disk4",
        containerUUID: "66666666-6666-4666-8666-666666666666",
        physicalStoreIdentifier: halfStub.identifier,
        physicalStoreUUID: halfStub.uuid,
        capacityCeilingBytes: halfStub.sizeBytes,
        capacityFreeBytes: halfStub.sizeBytes - 10_000_000,
        volumes: [
          StorageAPFSVolume(
            identifier: "disk4s1",
            uuid: "71111111-1111-4111-8111-111111111111",
            name: "Omarchy",
            roles: []
          )
        ]
      )
      let espPart = StoragePartition(
        identifier: "disk0s4",
        uuid: "44444444-4444-4444-8444-444444444444",
        contentType: "EFI",
        offsetBytes: halfStub.endBytes,
        sizeBytes: 524_288_000,
        volumeName: StorageTopology.replaceESPLabel
      )
      let bareStubPlusESPTopology = makeTestTopology(
        middle: [halfStub, espPart],
        extraContainers: [bareStubContainer]
      )
      XCTAssertFalse(bareStubPlusESPTopology.removalCanAcceptIncompleteLayout)
      let bareStubPlusESPDisplay = LiveInstallerEnvironment.display(
        host: eligibleHost,
        topology: bareStubPlusESPTopology,
        recognition: nil,
        engine: nil,
        engineFailure: rawEngineFailure,
        unsupportedModel: nil
      )
      XCTAssertTrue(bareStubPlusESPDisplay.blockingReason?.contains("Disk Utility") == true)
      XCTAssertFalse(
        bareStubPlusESPDisplay.blockingReason?.contains("Choose Installation → Remove Omarchy")
          == true
      )

      // 6. Single bare stub alone IS accepted by Remove -> Welcome directs to Remove.
      let singleBareTopology = makeTestTopology(
        middle: [halfStub],
        extraContainers: [bareStubContainer]
      )
      XCTAssertTrue(singleBareTopology.removalCanAcceptIncompleteLayout)
      let singleBareDisplay = LiveInstallerEnvironment.display(
        host: eligibleHost,
        topology: singleBareTopology,
        recognition: nil,
        engine: nil,
        engineFailure: rawEngineFailure,
        unsupportedModel: nil
      )
      XCTAssertTrue(
        singleBareDisplay.blockingReason?.contains("Choose Installation → Remove Omarchy") == true
      )

      // 7. Bare stub with a single ungrouped Update volume (macOS 27.2) blocks
      //    Welcome as an unfinished bare stub and directs to Disk Utility rather
      //    than treating the leftover container as clean or promising Remove yet.
      let bareWithUpdateContainer = StorageAPFSContainer(
        containerReference: "disk4",
        containerUUID: "44444444-4444-4444-8444-444444444444",
        physicalStoreIdentifier: "disk0s3",
        physicalStoreUUID: halfStub.uuid,
        capacityCeilingBytes: halfStub.sizeBytes,
        capacityFreeBytes: halfStub.sizeBytes - 10_000_000,
        volumes: [
          StorageAPFSVolume(
            identifier: "disk4s1",
            uuid: "99999999-9999-4999-8999-999999999999",
            name: "Omarchy",
            roles: []
          ),
          StorageAPFSVolume(
            identifier: "disk4s2",
            uuid: "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA",
            name: "Update",
            roles: ["Update"]
          ),
        ]
      )
      let bareWithUpdateTopology = makeTestTopology(
        middle: [halfStub],
        extraContainers: [bareWithUpdateContainer]
      )
      XCTAssertFalse(bareWithUpdateTopology.removalCanAcceptIncompleteLayout)
      let bareWithUpdateDisplay = LiveInstallerEnvironment.display(
        host: eligibleHost,
        topology: bareWithUpdateTopology,
        recognition: nil,
        engine: nil,
        engineFailure: nil,
        unsupportedModel: nil
      )
      XCTAssertTrue(bareWithUpdateDisplay.blockingReason?.contains("Disk Utility") == true)
      XCTAssertFalse(
        bareWithUpdateDisplay.blockingReason?.contains("Choose Installation → Remove Omarchy")
          == true
      )

      // 8. A complete 4-partition Omarchy install next to a foreign partition is
      //    refused by RemovalLayout.recognize -> Welcome must block with Disk
      //    Utility guidance (and leave existingInstalls empty) instead of sending
      //    the user to Remove Omarchy only for Remove to refuse.
      let completeStub = StoragePartition(
        identifier: "disk0s3",
        uuid: "33333333-3333-4333-8333-333333333333",
        contentType: "Apple_APFS",
        offsetBytes: macOSPart.endBytes,
        sizeBytes: FirmwareCatalog.defaultStubSizeBytes
      )
      let completeESP = StoragePartition(
        identifier: "disk0s4",
        uuid: "44444444-4444-4444-8444-444444444444",
        contentType: "EFI",
        offsetBytes: completeStub.endBytes,
        sizeBytes: 524_288_000,
        volumeName: "EFI - OMARC"
      )
      let completeBoot = StoragePartition(
        identifier: "disk0s5",
        uuid: "55551111-5555-4555-8555-555555555555",
        contentType: "Linux Filesystem",
        offsetBytes: completeESP.endBytes,
        sizeBytes: 2_147_483_648
      )
      let completeRoot = StoragePartition(
        identifier: "disk0s6",
        uuid: "66661111-6666-4666-8666-666666666666",
        contentType: "Linux Filesystem",
        offsetBytes: completeBoot.endBytes,
        sizeBytes: 120_000_000_000
      )
      let foreignTrailing = StoragePartition(
        identifier: "disk0s7",
        uuid: "77771111-7777-4777-8777-777777777777",
        contentType: "Linux Filesystem",
        offsetBytes: completeRoot.endBytes,
        sizeBytes: 10_000_000_000
      )
      let completeAloneRecovery = StoragePartition(
        identifier: "disk0s7",
        uuid: recoveryPart.uuid,
        contentType: "Apple_APFS_Recovery",
        offsetBytes: recoveryPart.offsetBytes,
        sizeBytes: recoveryPart.sizeBytes
      )
      let completeWithForeignRecovery = StoragePartition(
        identifier: "disk0s8",
        uuid: recoveryPart.uuid,
        contentType: "Apple_APFS_Recovery",
        offsetBytes: recoveryPart.offsetBytes,
        sizeBytes: recoveryPart.sizeBytes
      )
      let completeVG = "88888888-8888-4888-8888-888888888888"
      let completeStubContainer = StorageAPFSContainer(
        containerReference: "disk4",
        containerUUID: "99999999-9999-4999-8999-999999999999",
        physicalStoreIdentifier: "disk0s3",
        physicalStoreUUID: completeStub.uuid,
        capacityCeilingBytes: completeStub.sizeBytes,
        capacityFreeBytes: 1_500_000_000,
        volumes: [
          StorageAPFSVolume(
            identifier: "disk4s1",
            uuid: "AAAAAAAA-1111-4111-8111-AAAAAAAAAAAA",
            name: "Omarchy",
            roles: ["System"],
            volumeGroupUUID: completeVG
          ),
          StorageAPFSVolume(
            identifier: "disk4s2",
            uuid: "AAAAAAAA-2222-4222-8222-AAAAAAAAAAAA",
            name: "Omarchy - Data",
            roles: ["Data"],
            volumeGroupUUID: completeVG
          ),
          StorageAPFSVolume(
            identifier: "disk4s3",
            uuid: "AAAAAAAA-3333-4333-8333-AAAAAAAAAAAA",
            name: "Preboot",
            roles: ["Preboot"]
          ),
          StorageAPFSVolume(
            identifier: "disk4s4",
            uuid: "AAAAAAAA-4444-4444-8444-AAAAAAAAAAAA",
            name: "Recovery",
            roles: ["Recovery"]
          ),
        ],
        osInstallations: [
          StorageAPFSOSInstallation(
            volumeGroupUUID: completeVG,
            label: "Omarchy",
            isStub: true,
            version: "13.5",
            systemVolumeIdentifier: "disk4s1",
            dataVolumeIdentifier: "disk4s2",
            inspectionState: .verifiedMounted
          )
        ]
      )
      // Alone: RemovalLayout accepts -> existingInstalls populated and removable.
      let completeAloneTopology = makeTestTopology(
        middle: [completeStub, completeESP, completeBoot, completeRoot],
        extraContainers: [completeStubContainer],
        recovery: completeAloneRecovery
      )
      XCTAssertTrue(completeAloneTopology.removalCanAcceptIncompleteLayout)
      let completeAloneDisplay = LiveInstallerEnvironment.display(
        host: eligibleHost,
        topology: completeAloneTopology,
        recognition: nil,
        engine: nil,
        engineFailure: nil,
        unsupportedModel: nil
      )
      XCTAssertEqual(completeAloneDisplay.existingInstalls.map(\.sourceIdentifier), ["disk0s3"])
      XCTAssertTrue(completeAloneDisplay.existingInstallRemovable)
      XCTAssertNil(completeAloneDisplay.blockingReason)
      let removableGuidance = PlainLanguage.existingInstallRemovalGuidance(
        removable: completeAloneDisplay.existingInstallRemovable
      )
      XCTAssertTrue(removableGuidance.contains("Installation → Remove Omarchy"))

      // Beside a foreign partition: RemovalLayout refuses -> keep existingInstalls
      // populated so InstallerSession still enters .existingInstallRefused and
      // loads any pending Recovery handoff, while existingInstallRemovable == false
      // switches the panel copy to Disk Utility without promising Remove or blaming
      // "other partitions" (since multiple installs can also be non-removable).
      let completeWithForeignTopology = makeTestTopology(
        middle: [completeStub, completeESP, completeBoot, completeRoot, foreignTrailing],
        extraContainers: [completeStubContainer],
        recovery: completeWithForeignRecovery
      )
      XCTAssertFalse(completeWithForeignTopology.removalCanAcceptIncompleteLayout)
      let completeWithForeignDisplay = LiveInstallerEnvironment.display(
        host: eligibleHost,
        topology: completeWithForeignTopology,
        recognition: nil,
        engine: nil,
        engineFailure: nil,
        unsupportedModel: nil
      )
      XCTAssertEqual(
        completeWithForeignDisplay.existingInstalls.map(\.sourceIdentifier),
        ["disk0s3"]
      )
      XCTAssertFalse(completeWithForeignDisplay.existingInstallRemovable)
      XCTAssertNil(completeWithForeignDisplay.blockingReason)
      let nonRemovableGuidance = PlainLanguage.existingInstallRemovalGuidance(
        removable: completeWithForeignDisplay.existingInstallRemovable
      )
      XCTAssertTrue(nonRemovableGuidance.contains("Disk Utility"))
      XCTAssertFalse(nonRemovableGuidance.contains("Installation → Remove Omarchy"))
      XCTAssertFalse(nonRemovableGuidance.contains("other partitions"))
    }

    // MARK: - B5: LiveInstallerEnvironment Execution Authorization Wiring

    func testAuthorizeMachineOwnerAcceptsVolumeOwnerAndRejectsNonVolumeOwnerAdmin() throws {
      let sourceSystemUUID = "11111111-1111-1111-1111-111111111111"
      let sourceGroupUUID = "22222222-2222-2222-2222-222222222222"
      let sourcePrebootUUID = "33333333-3333-3333-3333-333333333333"
      let ownerUID = "55555555-5555-5555-5555-555555555555"
      let adminOnlyUID = "66666666-6666-6666-6666-666666666666"

      let context = SourceOwnerBootstrapContext(
        sourceSystemUUID: sourceSystemUUID,
        sourceGroupUUID: sourceGroupUUID,
        expectedSourceGroupUUID: sourceGroupUUID,
        sourcePrebootUUID: sourcePrebootUUID,
        expectedSourcePrebootUUID: sourcePrebootUUID
      )
      let prebootPlist = try PropertyListSerialization.data(
        fromPropertyList: [
          "owner-user": ["GeneratedUID": ownerUID],
          "admin-only": ["GeneratedUID": adminOnlyUID],
        ],
        format: .xml,
        options: 0
      )
      let listUsersPlist = try PropertyListSerialization.data(
        fromPropertyList: [
          "Users": [
            ["APFSCryptoUserUUID": ownerUID, "VolumeOwner": true],
            ["APFSCryptoUserUUID": adminOnlyUID, "VolumeOwner": false],
          ]
        ],
        format: .xml,
        options: 0
      )

      let authorizer = OwnerIdentityAuthorizer(
        credentialValidator: AppStubCredentialValidator(accepted: ["owner-user", "admin-only"]),
        administratorChecker: AppStubAdminChecker(admins: ["admin-only"]),
        bootstrapReader: AppStubBootstrapReader(
          liveContext: context,
          listUsers: listUsersPlist,
          prebootAdmins: prebootPlist
        )
      )

      let ownerAuth = try MachineOwnerAuthorization(
        username: "owner-user",
        password: Data("secret-pass".utf8)
      )
      let adminOnlyAuth = try MachineOwnerAuthorization(
        username: "admin-only",
        password: Data("secret-pass".utf8)
      )

      // Verified APFS VolumeOwner succeeds for both `.install` and `.retryRecoveryAuthorization`.
      XCTAssertNoThrow(
        try LiveInstallerEnvironment.authorizeMachineOwner(
          ownerAuth,
          operation: .install,
          authorizer: authorizer
        )
      )
      XCTAssertNoThrow(
        try LiveInstallerEnvironment.authorizeMachineOwner(
          ownerAuth,
          operation: .retryRecoveryAuthorization,
          authorizer: authorizer
        )
      )

      // Authenticated local admin who is NOT a VolumeOwner maps to `machineOwnerCredentialsRejected`
      // so the credential sheet reopens cleanly without losing the approved plan.
      XCTAssertThrowsError(
        try LiveInstallerEnvironment.authorizeMachineOwner(
          adminOnlyAuth,
          operation: .install,
          authorizer: authorizer
        )
      ) { error in
        XCTAssertEqual(
          error as? EngineXPCSubmissionError,
          .machineOwnerCredentialsRejected
        )
      }

      // Live source-identity drift maps to `InstallerPreSubmissionFailure` (zero disk changes).
      let brokenAuthorizer = OwnerIdentityAuthorizer(
        credentialValidator: AppStubCredentialValidator(accepted: ["owner-user"]),
        administratorChecker: AppStubAdminChecker(admins: []),
        bootstrapReader: FailingBootstrapReader()
      )
      XCTAssertThrowsError(
        try LiveInstallerEnvironment.authorizeMachineOwner(
          ownerAuth,
          operation: .install,
          authorizer: brokenAuthorizer
        )
      ) { error in
        XCTAssertTrue(error is InstallerPreSubmissionFailure)
      }
    }

    func testPythonFallbackChecksCompiledStagedStubParityAndEligibility() throws {
      // 1. Uncompiled board stays refused even with a signed hardwareProfile.
      let unknownHost = HostFirmwareProfile(
        deviceClass: "j999zap",
        chipID: 0x9999,
        systemFirmwareVersion: "mBoot-18000.161.10",
        macOSVersion: "26.6.2",
        sfrRestoreVersion: "25.7.83.0.0,0"
      )
      let unknownProfile = ResolvedBoardHardwareProfile(
        deviceIdentifier: "apple,j999z",
        profile: BoardHardwareProfile(
          deviceIdentifier: "apple,j999z",
          displayName: "Future Mac",
          chipIdentifier: "0x9999",
          minMacOSVersion: "26.6.2"
        ),
        chip: ChipHardwareProfile(chipIdentifier: "0x9999", minMacOSVersion: "26.6"),
        ipsws: [],
        allowsCustomBootArguments: false
      )
      XCTAssertThrowsError(
        try LiveInstallerEnvironment.validatePythonFallbackMetadataParity(
          firmware: unknownHost,
          stagedMetadata: .bundledDefault,
          signedHardwareProfile: unknownProfile
        )
      ) { error in
        guard case NativePlanningError.metadataDriftOnFallback(let detail) = error else {
          return XCTFail("Expected metadataDriftOnFallback, got \(error)")
        }
        XCTAssertTrue(detail.contains("j999zap"))
      }

      // 2. J613 signed-profile firmware selection divergence (`compiledStaged` 14.8.3 vs
      //    `enrichedStaged` 26.6.2 on `supported_fw = ["14.8.3", "26.6.2"]`) is caught.
      let j613Host = HostFirmwareProfile(
        deviceClass: "j613ap",
        chipID: 0x8122,
        systemFirmwareVersion: "mBoot-18000.161.10",
        macOSVersion: "26.6.2",
        sfrRestoreVersion: "25.7.83.0.0,0"
      )
      let j613RaisedProfile = ResolvedBoardHardwareProfile(
        deviceIdentifier: "apple,j613",
        profile: BoardHardwareProfile(
          deviceIdentifier: "apple,j613",
          displayName: "MacBook Air (13-inch, M3, 2024)",
          chipIdentifier: "0x8122",
          minMacOSVersion: "26.6.2"
        ),
        chip: ChipHardwareProfile(chipIdentifier: "0x8122", minMacOSVersion: "14.8.3"),
        ipsws: [],
        allowsCustomBootArguments: false
      )
      let dualFirmwareMeta = InstallerPayloadMetadata(
        defaultOSName: "Omarchy",
        supportedFirmware: ["14.8.3", "26.6.2"],
        partitions: InstallerPayloadMetadata.bundledDefault.partitions
      )
      XCTAssertThrowsError(
        try LiveInstallerEnvironment.validatePythonFallbackMetadataParity(
          firmware: j613Host,
          stagedMetadata: dualFirmwareMeta,
          signedHardwareProfile: j613RaisedProfile
        )
      ) { error in
        XCTAssertEqual(
          error as? NativePlanningError,
          .signedProfileFirmwareSelectionDivergence(
            compiledVersion: "14.8.3",
            profileVersion: "26.6.2"
          )
        )
      }

      // 3. Staged firmware ineligibility (`requireAvailable`) fails closed on fallback.
      let staleJ613Host = HostFirmwareProfile(
        deviceClass: "j613ap",
        chipID: 0x8122,
        systemFirmwareVersion: "iBoot-10151.140.19",
        macOSVersion: "14.8.3",
        sfrRestoreVersion: "23.10.220.0.0,0"
      )
      let macOS26OnlyMeta = InstallerPayloadMetadata(
        defaultOSName: "Omarchy",
        supportedFirmware: ["26.6.2"],
        partitions: InstallerPayloadMetadata.bundledDefault.partitions
      )
      XCTAssertThrowsError(
        try LiveInstallerEnvironment.validatePythonFallbackMetadataParity(
          firmware: staleJ613Host,
          stagedMetadata: macOS26OnlyMeta
        )
      ) { error in
        XCTAssertEqual(
          error as? FirmwareEligibilityError,
          .systemFirmwareOlderThanMacOS("26.6.2")
        )
      }

      // 4. Equal-stub-size IPSW restriction on J700 (`26.6` vs `26.6.2` both 6 GB)
      //    also fails closed on Python fallback.
      let j700Host = HostFirmwareProfile(
        deviceClass: "j700ap",
        chipID: 0x8140,
        systemFirmwareVersion: "mBoot-18000.161.10",
        macOSVersion: "26.6.2",
        sfrRestoreVersion: "25.7.83.0.0,0"
      )
      let ipsw266URL = try XCTUnwrap(
        URL(
          string:
            "https://updates.cdn-apple.com/2026SummerFCS/fullrestores/140-65618/10445B26-DE2C-43EC-9149-0A831602E74B/UniversalMac_26.6_25G72_Restore.ipsw"
        )
      )
      let ipsw2662URL = try XCTUnwrap(
        URL(
          string:
            "https://updates.cdn-apple.com/2026SummerFCS/fullrestores/140-75212/A2A24B94-1FC1-45A3-93F7-C51B02AF1F4D/UniversalMac_26.6.2_25G83_Restore.ipsw"
        )
      )
      let j700Restrict2662 = ResolvedBoardHardwareProfile(
        deviceIdentifier: "apple,j700",
        profile: BoardHardwareProfile(
          deviceIdentifier: "apple,j700",
          displayName: "MacBook Neo",
          chipIdentifier: "0x8140",
          minMacOSVersion: "26.6"
        ),
        chip: ChipHardwareProfile(chipIdentifier: "0x8140", minMacOSVersion: "26.6"),
        ipsws: [
          IPSWDescriptor(
            version: "26.6",
            minMacOSVersion: "26.0",
            minIBootVersion: "mBoot-18000.161.9",
            minSFRVersion: "25.7.72.0.0,0",
            expertOnly: false,
            deviceIdentifiers: ["apple,j700"],
            url: ipsw266URL
          ),
          IPSWDescriptor(
            version: "26.6.2",
            minMacOSVersion: "26.0",
            minIBootVersion: "mBoot-18000.161.10",
            minSFRVersion: "25.7.83.0.0,0",
            expertOnly: true,
            deviceIdentifiers: ["apple,j700"],
            url: ipsw2662URL
          ),
        ],
        allowsCustomBootArguments: true
      )
      let j700DualMeta = InstallerPayloadMetadata(
        defaultOSName: "Omarchy",
        supportedFirmware: ["26.6", "26.6.2"],
        partitions: InstallerPayloadMetadata.bundledDefault.partitions
      )
      XCTAssertThrowsError(
        try LiveInstallerEnvironment.validatePythonFallbackMetadataParity(
          firmware: j700Host,
          stagedMetadata: j700DualMeta,
          signedHardwareProfile: j700Restrict2662
        )
      ) { error in
        XCTAssertEqual(
          error as? NativePlanningError,
          .signedProfileFirmwareSelectionDivergence(
            compiledVersion: "26.6.2",
            profileVersion: "26.6"
          )
        )
      }
    }

    func testCompletionDisplayUsesDirectStartupDiskSteps() throws {
      let steps = ["enterOneTrueRecovery", "authenticateMachineOwner"]
      let direct = LiveInstallerEnvironment.completionDisplay(
        nextAction: .enterRecovery,
        requiredHumanSteps: steps,
        installConf: .recorded
      )
      let custom = LiveInstallerEnvironment.completionDisplay(
        nextAction: .enterRecovery,
        requiredHumanSteps: steps,
        installConf: .recorded,
        volumeName: "Omarchy Disk"
      )

      XCTAssertEqual(direct.handoff?.steps.last?.title, "Finish installation")
      XCTAssertEqual(
        try XCTUnwrap(direct.handoff?.steps.last?.detail),
        "Choose Omarchy, click Continue, then sign in with your macOS account."
      )
      XCTAssertEqual(custom.handoff?.steps.last?.title, "Finish installation")
      XCTAssertEqual(
        try XCTUnwrap(custom.handoff?.steps.last?.detail),
        "Choose Omarchy Disk, click Continue, then sign in with your macOS account."
      )
    }
  }

  private struct AppStubCredentialValidator: MachineOwnerCredentialValidating {
    let accepted: Set<String>
    func validate(_ authorization: MachineOwnerAuthorization) throws {
      guard accepted.contains(authorization.username) else {
        throw MachineOwnerCredentialValidationError.rejected
      }
    }
  }

  private struct AppStubAdminChecker: HelperAdministratorChecking {
    let admins: Set<String>
    func isAdministrator(_ username: String) -> Bool {
      admins.contains(username)
    }
  }

  private struct AppStubBootstrapReader: SourceOwnerBootstrapReading {
    let liveContext: SourceOwnerBootstrapContext
    let listUsers: Data
    let prebootAdmins: Data
    func resolveLiveSourceContext(
      expectedSourceGroupUUID: String?,
      targetGroupUUID: String?
    ) throws -> SourceOwnerBootstrapContext { liveContext }
    func readListUsersPlist(volumeUUID: UUID) throws -> Data { listUsers }
    func readPrebootAdminRecoveryInfoPlist(
      prebootMountPath: String,
      sourceGroupUUID: UUID
    ) throws -> Data { prebootAdmins }
  }

  private struct FailingBootstrapReader: SourceOwnerBootstrapReading {
    func resolveLiveSourceContext(
      expectedSourceGroupUUID: String?,
      targetGroupUUID: String?
    ) throws -> SourceOwnerBootstrapContext {
      throw OwnerIdentityError.sourceSystemVolumeUnavailable
    }
    func readListUsersPlist(volumeUUID: UUID) throws -> Data { Data() }
    func readPrebootAdminRecoveryInfoPlist(
      prebootMountPath: String,
      sourceGroupUUID: UUID
    ) throws -> Data { Data() }
  }
#endif
