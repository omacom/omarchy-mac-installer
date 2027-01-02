#if os(macOS)
  import Foundation
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  final class StorageTopologyTests: XCTestCase {
    func testProbeReplaysRealM1ProAfterMakeSpaceFixtureWithSingleLimitsCall() throws {
      let fixture = try fixtureDirectory("m1-pro-2026-09-28/after-make-space")
      let runner = RecordingFixtureRunner(directory: fixture)
      let topology = try StorageTopologyProbe(commands: runner).probe()

      XCTAssertEqual(topology.diskIdentifier, "disk0")
      XCTAssertEqual(topology.diskSizeBytes, 1_000_555_581_440)
      XCTAssertTrue(topology.isInternal)
      XCTAssertTrue(topology.isPhysical)
      XCTAssertTrue(topology.isGPT)
      XCTAssertEqual(topology.macOSPhysicalStoreIdentifier, "disk0s2")
      XCTAssertEqual(topology.macOSResizeLimits.minimumPreferredSizeBytes, 221_653_866_905)
      XCTAssertEqual(topology.macOSResizeLimits.minimumNoGuardSizeBytes, 210_916_448_665)
      XCTAssertEqual(topology.macOSResizeLimits.currentSizeBytes, 953_999_998_976)
      XCTAssertEqual(topology.macOSResizeLimits.containerCurrentSizeBytes, 953_999_998_976)
      XCTAssertEqual(topology.macOSResizeLimits.maximumSizeBytes, 994_662_584_320)
      XCTAssertEqual(
        topology.noGuardShrinkableBytes,
        953_999_998_976 - 210_916_448_665
      )
      XCTAssertEqual(topology.trappedContainerBytes, 0)
      XCTAssertEqual(topology.recognizeForInstall(), .clean)

      // Free space gap between disk0s2 and disk0s7 is synthesized cleanly.
      let freeSegments = topology.diskSegments.filter(\.isFreeSpace)
      XCTAssertEqual(freeSegments.count, 1)
      if case .freeSpace(let after, _, let size) = freeSegments[0] {
        XCTAssertEqual(after, "disk0s2")
        XCTAssertGreaterThan(size, 40_000_000_000)
      }

      // Single resize limits probe on single-container Mac.
      let limitsCalls = runner.recordedCommands.filter {
        if case .apfsResizeLimits = $0 { return true }
        return false
      }
      XCTAssertEqual(limitsCalls.count, 1)

      // Lossless bridge into removal recognition preserves distinct removal policy.
      let removalSnapshot = try XCTUnwrap(topology.removalSnapshot())
      let removalLayout = try RemovalLayout.recognize(removalSnapshot)
      guard case .freeSpace(let macOS, _, let trappedCeiling) = removalLayout else {
        return XCTFail("Expected removal .freeSpace, got \(removalLayout)")
      }
      XCTAssertEqual(macOS.identifier, "disk0s2")
      XCTAssertNil(trappedCeiling)
    }

    func testProbeReplaysRealConvergedExistingInstallAndUpdateVolumeFixtures() throws {
      for relative in [
        "m1-pro-2026-09-28/converged-before",
        "m1-pro-2026-11-20/update-volume",
      ] {
        let fixture = try fixtureDirectory(relative)
        let runner = RecordingFixtureRunner(directory: fixture)
        let topology = try StorageTopologyProbe(
          commands: runner,
          mountedVolumes: StubMountedSystemInspector(libraryStates: [:], versionResults: [:])
        ).probe()

        XCTAssertEqual(topology.trappedContainerBytes, 0, relative)
        guard case .completeInstalls(let installs) = topology.recognizeForInstall() else {
          return XCTFail("Expected .completeInstalls for \(relative)")
        }
        XCTAssertEqual(installs.count, 1, relative)
        XCTAssertEqual(installs[0].stubPartition.identifier, "disk0s3", relative)
        XCTAssertEqual(installs[0].espPartition.identifier, "disk0s4", relative)
        XCTAssertEqual(installs[0].espPartition.volumeName, "EFI - OMARC", relative)
        XCTAssertEqual(installs[0].bootPartition.identifier, "disk0s5", relative)
        XCTAssertEqual(installs[0].rootPartition.identifier, "disk0s6", relative)
        XCTAssertEqual(installs[0].label, "Omarchy", relative)

        // Stub container is never probed with `resizeContainer limits`.
        let limitsCalls = runner.recordedCommands.filter {
          if case .apfsResizeLimits = $0 { return true }
          return false
        }
        XCTAssertEqual(limitsCalls.count, 1, relative)

        // Removal bridge also recognizes the installation cleanly.
        let removalSnapshot = try XCTUnwrap(topology.removalSnapshot())
        let removalLayout = try RemovalLayout.recognize(removalSnapshot)
        guard case .installation(let installation, _, _, _) = removalLayout else {
          return XCTFail("Expected removal .installation for \(relative), got \(removalLayout)")
        }
        XCTAssertEqual(installation.name, "Omarchy", relative)
        XCTAssertEqual(installation.stub.identifier, "disk0s3", relative)
      }
    }

    func testProbeReplaysRealTrappedContainerFixture() throws {
      let fixture = try fixtureDirectory("trapped-space-apfs-shrink/after-stall")
      let runner = RecordingFixtureRunner(directory: fixture)
      let topology = try StorageTopologyProbe(commands: runner).probe()

      XCTAssertEqual(topology.macOSContainerCeilingBytes, 842_663_104_512)
      XCTAssertEqual(topology.macOSPhysicalStoreSizeBytes, 994_662_584_320)
      XCTAssertEqual(topology.trappedContainerBytes, 151_999_479_808)
      XCTAssertEqual(topology.macOSResizeLimits.minimumPreferredSizeBytes, 500_000_000_000)
      XCTAssertEqual(topology.macOSResizeLimits.minimumNoGuardSizeBytes, 400_000_000_000)
      XCTAssertEqual(topology.trappedTopology, .directToRecovery(trailingFreeBytes: 0))
      XCTAssertEqual(
        topology.recognizeForInstall(),
        .trappedContainer(
          trappedBytes: 151_999_479_808,
          topology: .directToRecovery(trailingFreeBytes: 0)
        )
      )

      let removalSnapshot = try XCTUnwrap(topology.removalSnapshot())
      let removalLayout = try RemovalLayout.recognize(removalSnapshot)
      guard case .trappedSpace(_, let ceiling, _, _) = removalLayout else {
        return XCTFail("Expected removal .trappedSpace, got \(removalLayout)")
      }
      XCTAssertEqual(ceiling, 842_663_104_512)
    }

    func testBareStubAndPartialInstallDistinguishInstallVsRemovalPolicies() throws {
      let bareTopology = Self.makeTopologyWithMiddlePartitions(
        middle: [
          StoragePartition(
            identifier: "disk0s3",
            uuid: "33333333-3333-3333-3333-333333333333",
            contentType: "Apple_APFS",
            offsetBytes: 700_000_000_000,
            sizeBytes: FirmwareCatalog.defaultStubSizeBytes
          )
        ],
        extraContainers: [
          StorageAPFSContainer(
            containerReference: "disk4",
            containerUUID: "44444444-4444-4444-4444-444444444444",
            physicalStoreIdentifier: "disk0s3",
            physicalStoreUUID: "33333333-3333-3333-3333-333333333333",
            capacityCeilingBytes: FirmwareCatalog.defaultStubSizeBytes,
            capacityFreeBytes: FirmwareCatalog.defaultStubSizeBytes - 10_000_000,
            volumes: [
              StorageAPFSVolume(
                identifier: "disk4s1",
                uuid: "55555555-5555-5555-5555-555555555555",
                name: "Omarchy",
                roles: []
              )
            ]
          )
        ]
      )
      XCTAssertTrue(bareTopology.completeExistingInstalls().isEmpty)
      guard case .bareStub(let stubPart, let volumeName) = bareTopology.recognizeForInstall() else {
        return XCTFail("Expected .bareStub")
      }
      XCTAssertEqual(stubPart.identifier, "disk0s3")
      XCTAssertEqual(volumeName, "Omarchy")
      let bareRemoval = try RemovalLayout.recognize(try XCTUnwrap(bareTopology.removalSnapshot()))
      guard case .bareStub(let removalBare, _, _, _) = bareRemoval else {
        return XCTFail("Expected removal .bareStub, got \(bareRemoval)")
      }
      XCTAssertEqual(removalBare.name, "Omarchy")

      // Partial install (stub + ESP + boot, missing root) is not a replace candidate
      // for install planning, while removal recognizes the 3-partition installation
      // (stub + ESP + 1 Linux partition) under its separate proof policy.
      let partialTopology = Self.makeTopologyWithMiddlePartitions(
        middle: [
          StoragePartition(
            identifier: "disk0s3",
            uuid: "33333333-3333-3333-3333-333333333333",
            contentType: "Apple_APFS",
            offsetBytes: 700_000_000_000,
            sizeBytes: FirmwareCatalog.defaultStubSizeBytes
          ),
          StoragePartition(
            identifier: "disk0s4",
            uuid: "44444444-4444-4444-4444-444444444444",
            contentType: "EFI",
            offsetBytes: 700_000_000_000 + FirmwareCatalog.defaultStubSizeBytes,
            sizeBytes: 524_288_000,
            volumeName: "EFI - OMARC"
          ),
          StoragePartition(
            identifier: "disk0s5",
            uuid: "55555555-5555-5555-5555-555555555555",
            contentType: "Linux Filesystem",
            offsetBytes: 700_000_000_000 + FirmwareCatalog.defaultStubSizeBytes + 524_288_000,
            sizeBytes: 2_147_483_648
          ),
        ],
        extraContainers: [
          StorageAPFSContainer(
            containerReference: "disk4",
            containerUUID: "66666666-6666-6666-6666-666666666666",
            physicalStoreIdentifier: "disk0s3",
            physicalStoreUUID: "33333333-3333-3333-3333-333333333333",
            capacityCeilingBytes: FirmwareCatalog.defaultStubSizeBytes,
            capacityFreeBytes: 1_400_000_000,
            volumes: [
              StorageAPFSVolume(
                identifier: "disk4s1",
                uuid: "77777777-7777-7777-7777-777777777777",
                name: "Omarchy",
                roles: ["System"],
                volumeGroupUUID: "88888888-8888-8888-8888-888888888888"
              ),
              StorageAPFSVolume(
                identifier: "disk4s2",
                uuid: "88888888-8888-8888-8888-888888888888",
                name: "Omarchy - Data",
                roles: ["Data"],
                volumeGroupUUID: "88888888-8888-8888-8888-888888888888"
              ),
              StorageAPFSVolume(
                identifier: "disk4s3",
                uuid: "99999999-9999-9999-9999-999999999999",
                name: "Preboot",
                roles: ["Preboot"]
              ),
              StorageAPFSVolume(
                identifier: "disk4s4",
                uuid: "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA",
                name: "Recovery",
                roles: ["Recovery"]
              ),
            ],
            volumeGroups: [
              StorageAPFSVolumeGroup(
                uuid: "88888888-8888-8888-8888-888888888888",
                systemVolumeIdentifier: "disk4s1",
                dataVolumeIdentifier: "disk4s2"
              )
            ],
            osInstallations: [
              StorageAPFSOSInstallation(
                volumeGroupUUID: "88888888-8888-8888-8888-888888888888",
                label: "Omarchy",
                isStub: true,
                version: "13.5",
                systemVolumeIdentifier: "disk4s1",
                dataVolumeIdentifier: "disk4s2"
              )
            ]
          )
        ]
      )
      XCTAssertTrue(partialTopology.completeExistingInstalls().isEmpty)
      guard case .partialInstall(let parts) = partialTopology.recognizeForInstall() else {
        return XCTFail("Expected .partialInstall")
      }
      XCTAssertEqual(parts.count, 3)
      // Removal policy intentionally allows removing 2-3 partition interrupted installs
      // (after corroborating files/journals), unlike install planning's 4-partition replace rule.
      let partialRemoval = try RemovalLayout.recognize(
        try XCTUnwrap(partialTopology.removalSnapshot())
      )
      guard case .installation(let partialInstall, _, _, _) = partialRemoval else {
        return XCTFail("Expected removal .installation for 3-part partial")
      }
      XCTAssertEqual(partialInstall.linux.count, 1)
    }

    func testSnapshotInspectorReusesTopologyVolumesWithoutCallingAPFSList() throws {
      let topology = Self.makeTopologyWithMiddlePartitions(middle: [], extraContainers: [])
      let runner = RecordingMacCommandRunner { command in
        switch command {
        case .apfsSnapshots(let vol) where vol.rawValue == "disk3s5":
          return try PropertyListSerialization.data(
            fromPropertyList: [
              "Snapshots": [
                [
                  "SnapshotName": "com.apple.TimeMachine.2026-12-19-080000.local",
                  "LimitingContainerShrink": true,
                ]
              ]
            ],
            format: .xml,
            options: 0
          )
        case .apfsSnapshots:
          return try PropertyListSerialization.data(
            fromPropertyList: ["Snapshots": []],
            format: .xml,
            options: 0
          )
        default:
          XCTFail("Unexpected command when topology already has volumes: \(command)")
          return Data()
        }
      }

      let constraint = APFSSnapshotInspector(commands: runner).constraint(in: topology)
      XCTAssertEqual(constraint, .timeMachine)
      XCTAssertFalse(
        runner.recorded.contains {
          if case .apfsVolumes = $0 { return true }
          return false
        }
      )
    }

    func testNativeHostInspectionGateProbesOnceAndZeroEngineUnpacks() async throws {
      let topology = Self.makeTopologyWithMiddlePartitions(middle: [], extraContainers: [])
      let firmware = HostFirmwareProfile(
        deviceClass: "j314sap",
        chipID: 0x6000,
        systemFirmwareVersion: "iBoot-10151.140.19",
        macOSVersion: "15.6",
        sfrRestoreVersion: "23.10.220.0.0,0"
      )
      let probeCount = Counter()
      let captured = Box<StorageTopology>()
      let capturedRecognition = Box<StorageInstallRecognition>()
      let gate = HostInspectionGate.native(
        observeHelperWork: { .idle },
        detectActiveResize: { .none },
        probeTopology: {
          probeCount.increment()
          return topology
        },
        inspectHost: { probed in
          AppleSiliconHostInspection(
            identity: AppleMacIdentity(
              model: "MacBookPro18,3",
              chip: "Apple M1 Pro",
              deviceIdentifier: "apple,j314s"
            ),
            eligibility: .requiresSignedCatalog,
            macOSVersion: "Version 15.6",
            powerSource: .ac,
            fileVaultEnabled: probed.fileVaultEnabled,
            storage: probed.apfsStorageInspection
          )
        },
        readFirmware: { firmware },
        onTopologyCaptured: { captured.set($0) },
        onRecognitionCaptured: { capturedRecognition.set($0) }
      )

      let outcome = try await gate.run(
        engineUnavailableMessage: "unavailable",
        engineIdentityMismatchMessage: "mismatch"
      )
      guard case .inspected(let host, let engine, let transcript, let failure) = outcome else {
        return XCTFail("Expected .inspected, got \(outcome)")
      }
      XCTAssertEqual(probeCount.value, 1)
      XCTAssertEqual(captured.get(), topology)
      XCTAssertEqual(capturedRecognition.get(), .clean)
      XCTAssertEqual(host.identity.deviceIdentifier, "apple,j314s")
      XCTAssertEqual(engine?.support, .supported)
      // `makeTopologyWithMiddlePartitions(middle: [])` has both macOS resize
      // (disk0s2) and a 294 GB unallocated free extent between disk0s2 and disk0s7.
      XCTAssertEqual(engine?.inventory?.candidates.count, 2)
      XCTAssertNotNil(transcript)
      XCTAssertNil(failure)
    }

    func testNativeHostInspectionGateShortCircuitsTrappedContainerWithoutExtraDiskutilCalls()
      async throws
    {
      let fixture = try fixtureDirectory("trapped-space-apfs-shrink/after-stall")
      let runner = RecordingFixtureRunner(directory: fixture)
      let topology = try StorageTopologyProbe(commands: runner).probe()
      let firmwareReadCount = Counter()
      let gate = HostInspectionGate.native(
        observeHelperWork: { .idle },
        detectActiveResize: { .none },
        probeTopology: { topology },
        inspectHost: { probed in
          AppleSiliconHostInspection(
            identity: AppleMacIdentity(
              model: "MacBookPro18,3",
              chip: "Apple M1 Pro",
              deviceIdentifier: "apple,j314s"
            ),
            eligibility: .requiresSignedCatalog,
            macOSVersion: "Version 15.6",
            powerSource: .ac,
            fileVaultEnabled: probed.fileVaultEnabled,
            storage: probed.apfsStorageInspection
          )
        },
        readFirmware: {
          firmwareReadCount.increment()
          return HostFirmwareProfile(
            deviceClass: "j314sap",
            chipID: 0x6000,
            systemFirmwareVersion: "iBoot-10151.140.19",
            macOSVersion: "15.6",
            sfrRestoreVersion: "23.10.220.0.0,0"
          )
        }
      )

      let outcome = try await gate.run(
        engineUnavailableMessage: "unavailable",
        engineIdentityMismatchMessage: "mismatch"
      )
      guard case .trappedContainer(_, let trappedTopology, let notch, let recoverable) = outcome
      else {
        return XCTFail("Expected .trappedContainer, got \(outcome)")
      }
      XCTAssertEqual(trappedTopology, .directToRecovery(trailingFreeBytes: 0))
      XCTAssertNotNil(notch)
      XCTAssertTrue(recoverable)
      XCTAssertEqual(firmwareReadCount.value, 0)
    }

    func testLiveReadOnlyTopologyAndFirmwareProbeMatchHostInspector() throws {
      try XCTSkipUnless(
        ProcessInfo.processInfo.environment["OMARCHY_RUN_LIVE_HARDWARE_TESTS"] == "1",
        "Set OMARCHY_RUN_LIVE_HARDWARE_TESTS=1 on physical Apple Silicon hardware to run live host checks."
      )
      let model = try SysctlHardwarePropertyReader().string(named: "hw.model")
      try XCTSkipIf(
        model.hasPrefix("VirtualMac"),
        "Physical Mac identity and internal-storage checks require real Apple Silicon hardware."
      )
      let host = try AppleSiliconHostInspector().inspect()
      let topology = try StorageTopologyProbe().probe()
      let hostFromTopology = try AppleSiliconHostInspector().inspect(using: topology)
      let firmware = try IOKitHostFirmwareReader().read()

      XCTAssertEqual(hostFromTopology.identity, host.identity)
      XCTAssertEqual(try firmware.normalizedDeviceIdentifier(), host.identity.deviceIdentifier)
      XCTAssertEqual(topology.macOSPhysicalStoreIdentifier, host.storage.physicalStoreIdentifier)
      XCTAssertEqual(topology.macOSContainerIdentifier, host.storage.containerIdentifier)
      XCTAssertGreaterThan(topology.diskSizeBytes, 0)
      XCTAssertGreaterThan(topology.macOSResizeLimits.minimumPreferredSizeBytes, 0)
    }

    func testProbeFailsClosedOnMissingPartitionsMissingISCMissingMacOSStoreAndDuplicateAPFSVolume()
      throws
    {
      let fixture = try fixtureDirectory("m1-pro-2026-09-28/after-make-space")

      // 1. Missing `Partitions` key in `diskutil list -plist internal physical` must fail closed
      //    and never synthesize whole-disk free space.
      let missingPartitionsRunner = OverrideFixtureRunner(directory: fixture) { command, data in
        guard case .internalPhysicalDisks = command else { return data }
        var plist = try XCTUnwrap(
          PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        )
        var disks = try XCTUnwrap(plist["AllDisksAndPartitions"] as? [[String: Any]])
        disks[0].removeValue(forKey: "Partitions")
        plist["AllDisksAndPartitions"] = disks
        return try PropertyListSerialization.data(
          fromPropertyList: plist, format: .xml, options: 0
        )
      }
      XCTAssertThrowsError(try StorageTopologyProbe(commands: missingPartitionsRunner).probe()) {
        XCTAssertEqual(
          $0 as? AppleSiliconHostInspectionError,
          .invalidCommandResponse("diskutil-list-internal-physical.Partitions")
        )
      }

      // 2. Empty `Partitions` array fails closed, and empty `StorageTopology.partitions` never
      //    synthesizes a whole-disk free segment.
      let emptyPartitionsRunner = OverrideFixtureRunner(directory: fixture) { command, data in
        guard case .internalPhysicalDisks = command else { return data }
        var plist = try XCTUnwrap(
          PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        )
        var disks = try XCTUnwrap(plist["AllDisksAndPartitions"] as? [[String: Any]])
        disks[0]["Partitions"] = []
        plist["AllDisksAndPartitions"] = disks
        return try PropertyListSerialization.data(
          fromPropertyList: plist, format: .xml, options: 0
        )
      }
      XCTAssertThrowsError(try StorageTopologyProbe(commands: emptyPartitionsRunner).probe()) {
        XCTAssertEqual(
          $0 as? AppleSiliconHostInspectionError,
          .invalidCommandResponse("diskutil-list-internal-physical.Partitions")
        )
      }
      let emptyTopology = StorageTopology(
        diskIdentifier: "disk0",
        diskSizeBytes: 512_000_000_000,
        isInternal: true,
        fileVaultEnabled: true,
        macOSContainerIdentifier: "disk3",
        macOSContainerUUID: "CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC",
        macOSPhysicalStoreIdentifier: "disk0s2",
        macOSPhysicalStoreUUID: "22222222-2222-2222-2222-222222222222",
        macOSContainerSizeBytes: 500_000_000_000,
        macOSContainerCeilingBytes: 500_000_000_000,
        macOSContainerFreeBytes: 200_000_000_000,
        macOSPhysicalStoreSizeBytes: 500_000_000_000,
        macOSResizeLimits: APFSResizeLimits(minimumPreferredSizeBytes: 300_000_000_000),
        partitions: [],
        containers: []
      )
      XCTAssertTrue(emptyTopology.diskSegments.isEmpty)

      // 3. Missing `Apple_APFS_ISC` at Partitions[0] fails closed.
      let missingISCRunner = OverrideFixtureRunner(directory: fixture) { command, data in
        guard case .internalPhysicalDisks = command else { return data }
        var plist = try XCTUnwrap(
          PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        )
        var disks = try XCTUnwrap(plist["AllDisksAndPartitions"] as? [[String: Any]])
        var parts = try XCTUnwrap(disks[0]["Partitions"] as? [[String: Any]])
        parts.removeFirst()  // drop disk0s1 (Apple_APFS_ISC)
        disks[0]["Partitions"] = parts
        plist["AllDisksAndPartitions"] = disks
        return try PropertyListSerialization.data(
          fromPropertyList: plist, format: .xml, options: 0
        )
      }
      XCTAssertThrowsError(try StorageTopologyProbe(commands: missingISCRunner).probe()) {
        XCTAssertEqual(
          $0 as? AppleSiliconHostInspectionError,
          .unsupportedStorage("missing-apple-apfs-isc")
        )
      }

      // 4. Missing macOS physical store (`disk0s2`) in `Partitions` fails closed.
      let missingStoreRunner = OverrideFixtureRunner(directory: fixture) { command, data in
        guard case .internalPhysicalDisks = command else { return data }
        var plist = try XCTUnwrap(
          PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        )
        var disks = try XCTUnwrap(plist["AllDisksAndPartitions"] as? [[String: Any]])
        let parts = try XCTUnwrap(disks[0]["Partitions"] as? [[String: Any]])
        disks[0]["Partitions"] = parts.filter { ($0["DeviceIdentifier"] as? String) != "disk0s2" }
        plist["AllDisksAndPartitions"] = disks
        return try PropertyListSerialization.data(
          fromPropertyList: plist, format: .xml, options: 0
        )
      }
      XCTAssertThrowsError(try StorageTopologyProbe(commands: missingStoreRunner).probe()) {
        XCTAssertEqual(
          $0 as? AppleSiliconHostInspectionError,
          .unsupportedStorage("missing-macos-physical-store")
        )
      }

      // 5. Duplicate APFS volume `DeviceIdentifier` fails closed instead of trapping.
      let duplicateVolumeRunner = OverrideFixtureRunner(directory: fixture) { command, data in
        guard case .apfsListAll = command else { return data }
        var plist = try XCTUnwrap(
          PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        )
        var containers = try XCTUnwrap(plist["Containers"] as? [[String: Any]])
        let rootIdx = try XCTUnwrap(
          containers.firstIndex { ($0["ContainerReference"] as? String) == "disk4" }
        )
        var vols = try XCTUnwrap(containers[rootIdx]["Volumes"] as? [[String: Any]])
        vols.append(vols[0])
        containers[rootIdx]["Volumes"] = vols
        plist["Containers"] = containers
        return try PropertyListSerialization.data(
          fromPropertyList: plist, format: .xml, options: 0
        )
      }
      XCTAssertThrowsError(try StorageTopologyProbe(commands: duplicateVolumeRunner).probe()) {
        XCTAssertEqual(
          $0 as? AppleSiliconHostInspectionError,
          .invalidCommandResponse("diskutil-apfs-duplicate-volume")
        )
      }

      // 6. Invalid `MinimumSizeNoGuard > maxAllowedMinimum`, malformed/float/bool optional
      //    resize metrics, or mismatched `ContainerCurrentSize` fail closed with
      //    `.inconsistentResizeMetrics` (reachable by `PlainLanguage`), whereas
      //    `MinimumSizeNoGuard > MinimumSizePreferred` (still <= maxAllowedMinimum) is accepted
      //    per `omarchy_asahi.py:1885-1899`!
      let validHigherNoGuardRunner = OverrideFixtureRunner(directory: fixture) { command, data in
        guard case .apfsResizeLimits = command else { return data }
        var plist = try XCTUnwrap(
          PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        )
        plist["MinimumSizeNoGuard"] = 300_000_000_000  // > MinimumSizePreferred (221 GB), <= 954 GB
        return try PropertyListSerialization.data(
          fromPropertyList: plist, format: .xml, options: 0
        )
      }
      let higherNoGuardTopology = try StorageTopologyProbe(
        commands: validHigherNoGuardRunner
      ).probe()
      XCTAssertEqual(
        higherNoGuardTopology.macOSResizeLimits.effectiveMinimumSizeBytes,
        300_000_000_000
      )

      let floatNoGuardRunner = OverrideFixtureRunner(directory: fixture) { command, data in
        guard case .apfsResizeLimits = command else { return data }
        var plist = try XCTUnwrap(
          PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        )
        plist["MinimumSizeNoGuard"] = 210_916_448_665.5
        return try PropertyListSerialization.data(
          fromPropertyList: plist, format: .xml, options: 0
        )
      }
      XCTAssertThrowsError(try StorageTopologyProbe(commands: floatNoGuardRunner).probe()) {
        guard case AppleSiliconHostInspectionError.inconsistentResizeMetrics = $0 else {
          return XCTFail("Expected inconsistentResizeMetrics, got \($0)")
        }
      }

      let boolCurrentRunner = OverrideFixtureRunner(directory: fixture) { command, data in
        guard case .apfsResizeLimits = command else { return data }
        var plist = try XCTUnwrap(
          PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        )
        plist["CurrentSize"] = true
        return try PropertyListSerialization.data(
          fromPropertyList: plist, format: .xml, options: 0
        )
      }
      XCTAssertThrowsError(try StorageTopologyProbe(commands: boolCurrentRunner).probe()) {
        guard case AppleSiliconHostInspectionError.inconsistentResizeMetrics = $0 else {
          return XCTFail("Expected inconsistentResizeMetrics, got \($0)")
        }
      }

      let badContainerCurrentRunner = OverrideFixtureRunner(directory: fixture) { command, data in
        guard case .apfsResizeLimits = command else { return data }
        var plist = try XCTUnwrap(
          PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        )
        plist["ContainerCurrentSize"] = 123_456_789
        return try PropertyListSerialization.data(
          fromPropertyList: plist, format: .xml, options: 0
        )
      }
      XCTAssertThrowsError(try StorageTopologyProbe(commands: badContainerCurrentRunner).probe()) {
        guard case AppleSiliconHostInspectionError.inconsistentResizeMetrics = $0 else {
          return XCTFail("Expected inconsistentResizeMetrics, got \($0)")
        }
      }

      // Container ceiling exceeding physical store size or free > total MUST also map to
      // `.inconsistentResizeMetrics` so PlainLanguage renders the resize-metrics card.
      let ceilingExceedsStoreRunner = OverrideFixtureRunner(directory: fixture) { command, data in
        guard case .partitionInfo(let id) = command, id.rawValue == "disk0s2" else { return data }
        var plist = try XCTUnwrap(
          PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        )
        plist["Size"] = 100_000_000_000
        return try PropertyListSerialization.data(
          fromPropertyList: plist, format: .xml, options: 0
        )
      }
      XCTAssertThrowsError(
        try StorageTopologyProbe(commands: ceilingExceedsStoreRunner).probe()
      ) {
        guard case AppleSiliconHostInspectionError.inconsistentResizeMetrics = $0 else {
          return XCTFail("Expected inconsistentResizeMetrics, got \($0)")
        }
      }

      let freeExceedsTotalRunner = OverrideFixtureRunner(directory: fixture) { command, data in
        guard case .rootDiskInfo = command else { return data }
        var plist = try XCTUnwrap(
          PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        )
        plist["APFSContainerFree"] = 999_999_999_999_999
        return try PropertyListSerialization.data(
          fromPropertyList: plist, format: .xml, options: 0
        )
      }
      XCTAssertThrowsError(
        try StorageTopologyProbe(commands: freeExceedsTotalRunner).probe()
      ) {
        guard case AppleSiliconHostInspectionError.inconsistentResizeMetrics = $0 else {
          return XCTFail("Expected inconsistentResizeMetrics, got \($0)")
        }
      }

      // 7. Missing or float `diskInfo["Size"]`, missing `APFSVolumeGroupID`, and
      //    non-ISC raw `Partitions[0]["Content"]` fail closed.
      let missingDiskInfoSizeRunner = OverrideFixtureRunner(directory: fixture) { command, data in
        guard case .diskInfo = command else { return data }
        var plist = try XCTUnwrap(
          PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        )
        plist.removeValue(forKey: "Size")
        return try PropertyListSerialization.data(
          fromPropertyList: plist, format: .xml, options: 0
        )
      }
      XCTAssertThrowsError(try StorageTopologyProbe(commands: missingDiskInfoSizeRunner).probe()) {
        XCTAssertEqual(
          $0 as? AppleSiliconHostInspectionError,
          .invalidCommandResponse("diskutil.Size")
        )
      }

      let missingRootVGRunner = OverrideFixtureRunner(directory: fixture) { command, data in
        guard case .rootDiskInfo = command else { return data }
        var plist = try XCTUnwrap(
          PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        )
        plist.removeValue(forKey: "APFSVolumeGroupID")
        return try PropertyListSerialization.data(
          fromPropertyList: plist, format: .xml, options: 0
        )
      }
      XCTAssertThrowsError(try StorageTopologyProbe(commands: missingRootVGRunner).probe()) {
        XCTAssertEqual(
          $0 as? AppleSiliconHostInspectionError,
          .invalidCommandResponse("diskutil.APFSVolumeGroupID")
        )
      }

      let rawOrderNonISCRunner = OverrideFixtureRunner(directory: fixture) { command, data in
        guard case .internalPhysicalDisks = command else { return data }
        var plist = try XCTUnwrap(
          PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        )
        var disks = try XCTUnwrap(plist["AllDisksAndPartitions"] as? [[String: Any]])
        var parts = try XCTUnwrap(disks[0]["Partitions"] as? [[String: Any]])
        // Raw Partitions[0] is now Apple_APFS even though offset sort puts ISC first.
        parts.swapAt(0, 1)
        disks[0]["Partitions"] = parts
        plist["AllDisksAndPartitions"] = disks
        return try PropertyListSerialization.data(
          fromPropertyList: plist, format: .xml, options: 0
        )
      }
      XCTAssertThrowsError(try StorageTopologyProbe(commands: rawOrderNonISCRunner).probe()) {
        XCTAssertEqual(
          $0 as? AppleSiliconHostInspectionError,
          .unsupportedStorage("missing-apple-apfs-isc")
        )
      }
    }

    private func secondaryInfoRunner(
      _ fixture: URL, overriding fields: [String: String]
    ) -> OverrideFixtureRunner {
      OverrideFixtureRunner(directory: fixture) { command, data in
        guard case .partitionInfo(let id) = command, id.rawValue == "disk2s2" else { return data }
        var info = try XCTUnwrap(
          PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        )
        info.merge(fields) { _, value in value }
        return try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0)
      }
    }

    func testSecondarySystemMountPointRequiresMatchingVolumeInfo() throws {
      let fixture = try fixtureDirectory("m1-pro-2026-09-28/converged-before")
      let path = "/Volumes/Omarchy"
      func inspect(_ fields: [String: String]) throws -> StorageAPFSOSInstallation {
        let topology = try StorageTopologyProbe(
          commands: secondaryInfoRunner(fixture, overriding: fields),
          mountedVolumes: StubMountedSystemInspector(
            libraryStates: [path: .present], versionResults: [path: .found("27.4")]
          )
        ).probe()
        return try XCTUnwrap(topology.container(forPhysicalStore: "disk0s3")?.osInstallations.first)
      }

      // The captured apfs list omits MountPoint, but diskutil info reports it.
      let system = try inspect([:])
      XCTAssertEqual(system.inspectionState, .verifiedMounted)
      XCTAssertEqual(system.version, "27.4")
      for (key, value) in [
        ("DeviceIdentifier", "disk2s3"), ("VolumeUUID", "00000000-0000-0000-0000-000000000000"),
        ("MountPoint", ""), ("MountPoint", "/"), ("MountPoint", "relative"),
      ] {
        XCTAssertEqual(try inspect([key: value]).inspectionState, .unmountedUnverified)
      }
    }

    func testProbeDoesNotFabricateVersionStringsAndDistinguishesUnmountedFromMountedVolumes()
      throws
    {
      let fixture = try fixtureDirectory("m1-pro-2026-09-28/converged-before")

      // 1. Simulate an unmounted `disk2s2` ("Omarchy") and check that it stays
      //    `.unmountedUnverified` with `version == nil` (never fabricated `"stub"`).
      let unmountedTopology = try StorageTopologyProbe(
        commands: secondaryInfoRunner(fixture, overriding: ["MountPoint": ""])
      ).probe()
      let unmountedStubContainer = try XCTUnwrap(
        unmountedTopology.container(forPhysicalStore: "disk0s3")
      )
      XCTAssertEqual(unmountedStubContainer.osInstallations.count, 1)
      XCTAssertEqual(
        unmountedStubContainer.osInstallations[0].inspectionState,
        .unmountedUnverified
      )
      XCTAssertNil(unmountedStubContainer.osInstallations[0].version)
      XCTAssertFalse(unmountedStubContainer.osInstallations[0].isVerifiedStub)
      // Strict completeExistingInstalls(includeUnmountedStubCandidates: false) requires verified stub,
      // while recognizeForInstall() still catches the unmounted 4-partition Omarchy install!
      XCTAssertTrue(unmountedTopology.completeExistingInstalls().isEmpty)
      guard case .completeInstalls(let recognized) = unmountedTopology.recognizeForInstall() else {
        return XCTFail("Expected .completeInstalls for unmounted Omarchy install")
      }
      XCTAssertEqual(recognized.count, 1)

      // 2. When `disk2s2` IS mounted with missing `SystemVersion.plist` and no `/Library`,
      //    Swift leaves `version == nil` (never fabricates `"stub"`!) and sets `isVerifiedStub`.
      let mountedRunner = OverrideFixtureRunner(directory: fixture) { command, data in
        guard case .apfsListAll = command else { return data }
        var plist = try XCTUnwrap(
          PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        )
        var containers = try XCTUnwrap(plist["Containers"] as? [[String: Any]])
        let idx = try XCTUnwrap(
          containers.firstIndex { ($0["ContainerReference"] as? String) == "disk2" }
        )
        var vols = try XCTUnwrap(containers[idx]["Volumes"] as? [[String: Any]])
        let sysIdx = try XCTUnwrap(
          vols.firstIndex { ($0["DeviceIdentifier"] as? String) == "disk2s2" }
        )
        vols[sysIdx]["MountPoint"] = "/Volumes/OmarchyStub"
        containers[idx]["Volumes"] = vols
        plist["Containers"] = containers
        return try PropertyListSerialization.data(
          fromPropertyList: plist, format: .xml, options: 0
        )
      }
      let mountedInspector = StubMountedSystemInspector(
        libraryStates: ["/Volumes/OmarchyStub": .absent],
        versionResults: ["/Volumes/OmarchyStub": .notFound]
      )
      let mountedTopology = try StorageTopologyProbe(
        commands: mountedRunner,
        mountedVolumes: mountedInspector
      ).probe()
      let mountedStub = try XCTUnwrap(
        mountedTopology.container(forPhysicalStore: "disk0s3")?.osInstallations.first
      )
      XCTAssertEqual(mountedStub.inspectionState, .verifiedMounted)
      XCTAssertTrue(mountedStub.isVerifiedStub)
      XCTAssertNil(mountedStub.version)

      // 3. Permission-denied (`EACCES`/`EPERM`) on `SystemVersion*.plist` on a mounted secondary
      //    volume MUST classify as `.unreadablePermissionDenied` (distinct from
      //    `.unmountedUnverified` so callers fail closed without invoking unprivileged Python).
      let permissionDeniedInspector = StubMountedSystemInspector(
        libraryStates: ["/Volumes/OmarchyStub": .absent],
        versionResults: ["/Volumes/OmarchyStub": .unreadablePermissionDenied]
      )
      let permissionDeniedTopology = try StorageTopologyProbe(
        commands: mountedRunner,
        mountedVolumes: permissionDeniedInspector
      ).probe()
      let deniedStub = try XCTUnwrap(
        permissionDeniedTopology.container(forPhysicalStore: "disk0s3")?.osInstallations.first
      )
      XCTAssertEqual(deniedStub.inspectionState, .unreadablePermissionDenied)
      XCTAssertNil(deniedStub.version)
      XCTAssertFalse(deniedStub.isVerifiedStub)
      XCTAssertTrue(deniedStub.isUnreadablePermissionDenied)

      // 4. Secondary unmounted containers above the 1.5 GB `can_resize` floor MUST be probed
      //    for `resizeLimits` so Python fallback cannot select an unprobed container.
      let largeUnmountedSecondary = StorageAPFSContainer(
        containerReference: "disk9",
        containerUUID: "99999999-9999-9999-9999-999999999999",
        physicalStoreIdentifier: "disk0s9",
        physicalStoreUUID: "88888888-8888-8888-8888-888888888888",
        capacityCeilingBytes: 200_000_000_000,
        capacityFreeBytes: 120_000_000_000,
        volumes: [],
        osInstallations: [
          StorageAPFSOSInstallation(
            volumeGroupUUID: "77777777-7777-7777-7777-777777777777",
            label: "Secondary macOS",
            isStub: false,
            version: nil,
            systemVolumeIdentifier: "disk9s1",
            dataVolumeIdentifier: "disk9s5",
            inspectionState: .unmountedUnverified
          )
        ]
      )
      XCTAssertTrue(
        StorageTopologyProbe.needsResizeLimitsProbe(
          container: largeUnmountedSecondary,
          isEdu128GB: false
        )
      )
      XCTAssertFalse(
        StorageTopologyProbe.needsResizeLimitsProbe(
          container: unmountedStubContainer,
          isEdu128GB: false
        )
      )
    }

    func testRecognizeForInstallScansOmarchyMarkersOutsideStandardPartitionOrder() {
      let base = Self.makeTopologyWithMiddlePartitions(middle: [], extraContainers: [])
      // Place an `EFI - OMARC` partition AFTER Apple Recovery (so Recovery is NOT last!).
      let trailingOmarchyESP = StoragePartition(
        identifier: "disk0s8",
        uuid: "88888888-8888-8888-8888-888888888888",
        contentType: "EFI",
        offsetBytes: base.partitions.last!.endBytes,
        sizeBytes: 524_288_000,
        volumeName: "EFI - OMARC"
      )
      let nonStandardTopology = StorageTopology(
        diskIdentifier: base.diskIdentifier,
        deviceTreePath: base.deviceTreePath,
        diskSizeBytes: base.diskSizeBytes + 1_000_000_000,
        contentScheme: base.contentScheme,
        isInternal: true,
        isPhysical: true,
        fileVaultEnabled: true,
        macOSContainerIdentifier: base.macOSContainerIdentifier,
        macOSContainerUUID: base.macOSContainerUUID,
        macOSPhysicalStoreIdentifier: base.macOSPhysicalStoreIdentifier,
        macOSPhysicalStoreUUID: base.macOSPhysicalStoreUUID,
        macOSContainerSizeBytes: base.macOSContainerSizeBytes,
        macOSContainerCeilingBytes: base.macOSContainerCeilingBytes,
        macOSContainerFreeBytes: base.macOSContainerFreeBytes,
        macOSPhysicalStoreSizeBytes: base.macOSPhysicalStoreSizeBytes,
        macOSResizeLimits: base.macOSResizeLimits,
        partitions: base.partitions + [trailingOmarchyESP],
        containers: base.containers
      )
      guard case .partialInstall(let detected) = nonStandardTopology.recognizeForInstall() else {
        return XCTFail("Expected .partialInstall even when Recovery is not last")
      }
      XCTAssertEqual(detected, [trailingOmarchyESP])
    }

    func testUnrelatedNonOmarchyLinuxPartitionsAreNotMisclassifiedAsOmarchyPartialInstall() {
      let fedoraStub = StoragePartition(
        identifier: "disk0s3",
        uuid: "33333333-3333-3333-3333-333333333333",
        contentType: "Apple_APFS",
        offsetBytes: 700_000_000_000,
        sizeBytes: FirmwareCatalog.defaultStubSizeBytes
      )
      let fedoraESP = StoragePartition(
        identifier: "disk0s4",
        uuid: "44444444-4444-4444-4444-444444444444",
        contentType: "EFI",
        offsetBytes: fedoraStub.endBytes,
        sizeBytes: 524_288_000,
        volumeName: "EFI - FEDOR"
      )
      let fedoraRoot = StoragePartition(
        identifier: "disk0s5",
        uuid: "55555555-5555-5555-5555-555555555555",
        contentType: "Linux Filesystem",
        offsetBytes: fedoraESP.endBytes,
        sizeBytes: 100_000_000_000
      )
      let fedoraContainer = StorageAPFSContainer(
        containerReference: "disk4",
        containerUUID: "66666666-6666-6666-6666-666666666666",
        physicalStoreIdentifier: "disk0s3",
        physicalStoreUUID: fedoraStub.uuid,
        capacityCeilingBytes: fedoraStub.sizeBytes,
        capacityFreeBytes: 1_400_000_000,
        volumes: [],
        osInstallations: [
          StorageAPFSOSInstallation(
            volumeGroupUUID: "77777777-7777-7777-7777-777777777777",
            label: "Fedora",
            isStub: true,
            version: "13.5",
            systemVolumeIdentifier: "disk4s1",
            dataVolumeIdentifier: "disk4s2"
          )
        ]
      )
      let topology = Self.makeTopologyWithMiddlePartitions(
        middle: [fedoraStub, fedoraESP, fedoraRoot],
        extraContainers: [fedoraContainer]
      )
      XCTAssertEqual(topology.recognizeForInstall(osLabel: "Omarchy"), .clean)
    }

    func testNativeHostInspectionGateFallsBackOnlyOnUnmountedNonBootedOSContainer() async throws {
      let fixture = try fixtureDirectory("m1-pro-2026-09-28/converged-before")
      let topology = try StorageTopologyProbe(
        commands: secondaryInfoRunner(fixture, overriding: ["MountPoint": ""])
      ).probe()
      let firmware = HostFirmwareProfile(
        deviceClass: "j314sap",
        chipID: 0x6000,
        systemFirmwareVersion: "iBoot-10151.140.19",
        macOSVersion: "15.6",
        sfrRestoreVersion: "23.10.220.0.0,0"
      )
      let fallbackCount = Counter()
      let capturedRecognition = Box<StorageInstallRecognition>()
      let cleanFallbackOutput = try NativeInstallPlanner().inspect(
        topology: Self.makeTopologyWithMiddlePartitions(middle: [], extraContainers: []),
        firmware: firmware
      )

      let fallbackProbeCalls = Counter()
      let mountedContainers = topology.containers.map { container in
        StorageAPFSContainer(
          containerReference: container.containerReference,
          containerUUID: container.containerUUID,
          physicalStoreIdentifier: container.physicalStoreIdentifier,
          physicalStoreUUID: container.physicalStoreUUID,
          capacityCeilingBytes: container.capacityCeilingBytes,
          capacityFreeBytes: container.capacityFreeBytes,
          volumes: container.volumes,
          volumeGroups: container.volumeGroups,
          osInstallations: container.osInstallations.map { os in
            StorageAPFSOSInstallation(
              volumeGroupUUID: os.volumeGroupUUID,
              label: os.label,
              isStub: os.inspectionState == .unmountedUnverified ? true : os.isStub,
              version: os.version ?? "13.5",
              systemVolumeIdentifier: os.systemVolumeIdentifier,
              dataVolumeIdentifier: os.dataVolumeIdentifier,
              inspectionState: .verifiedMounted
            )
          },
          resizeLimits: container.resizeLimits
        )
      }
      let mountedPostFallbackTopology = StorageTopology(
        diskIdentifier: topology.diskIdentifier,
        diskSizeBytes: topology.diskSizeBytes,
        isInternal: topology.isInternal,
        fileVaultEnabled: topology.fileVaultEnabled,
        macOSContainerIdentifier: topology.macOSContainerIdentifier,
        macOSContainerUUID: topology.macOSContainerUUID,
        macOSPhysicalStoreIdentifier: topology.macOSPhysicalStoreIdentifier,
        macOSPhysicalStoreUUID: topology.macOSPhysicalStoreUUID,
        macOSContainerSizeBytes: topology.macOSContainerSizeBytes,
        macOSContainerCeilingBytes: topology.macOSContainerCeilingBytes,
        macOSContainerFreeBytes: topology.macOSContainerFreeBytes,
        macOSPhysicalStoreSizeBytes: topology.macOSPhysicalStoreSizeBytes,
        macOSResizeLimits: topology.macOSResizeLimits,
        partitions: topology.partitions,
        containers: mountedContainers
      )
      let gate = HostInspectionGate.native(
        observeHelperWork: { .idle },
        detectActiveResize: { .none },
        probeTopology: {
          fallbackProbeCalls.increment()
          // Probe 1 sees the unmounted secondary OS container; after Python
          // fallback mounts it, probe 2 observes `.verifiedMounted` matching
          // Phase 3's `LiveMacGeometryObserver`.
          return fallbackProbeCalls.value == 1 ? topology : mountedPostFallbackTopology
        },
        inspectHost: { probed in
          AppleSiliconHostInspection(
            identity: AppleMacIdentity(
              model: "MacBookPro18,3",
              chip: "Apple M1 Pro",
              deviceIdentifier: "apple,j314s"
            ),
            eligibility: .requiresSignedCatalog,
            macOSVersion: "Version 15.6",
            powerSource: .ac,
            fileVaultEnabled: probed.fileVaultEnabled,
            storage: probed.apfsStorageInspection
          )
        },
        readFirmware: { firmware },
        onRecognitionCaptured: { capturedRecognition.set($0) },
        fallbackInspectEngine: { _ in
          fallbackCount.increment()
          return HostInspectionGate.EngineInspectionOutput(
            validated: cleanFallbackOutput.validated,
            transcript: cleanFallbackOutput.transcript
          )
        }
      )

      let outcome = try await gate.run(
        engineUnavailableMessage: "unavailable",
        engineIdentityMismatchMessage: "mismatch"
      )
      guard case .inspected(_, let engine, _, let failure) = outcome else {
        return XCTFail("Expected .inspected, got \(outcome)")
      }
      XCTAssertEqual(fallbackCount.value, 1)
      XCTAssertEqual(engine?.support, .supported)
      XCTAssertNil(failure)
      guard case .completeInstalls(let installs) = capturedRecognition.get() else {
        return XCTFail("Expected .completeInstalls captured before fallback")
      }
      XCTAssertEqual(installs.count, 1)

      // Permission-denied mounted secondary OS MUST fail closed WITHOUT invoking Python fallback!
      let deniedFallbackCount = Counter()
      let deniedContainer = StorageAPFSContainer(
        containerReference: "disk9",
        containerUUID: "99999999-9999-9999-9999-999999999999",
        physicalStoreIdentifier: "disk0s3",
        physicalStoreUUID: "33333333-3333-3333-3333-333333333333",
        capacityCeilingBytes: 120_000_000_000,
        capacityFreeBytes: 90_000_000_000,
        volumes: [],
        osInstallations: [
          StorageAPFSOSInstallation(
            volumeGroupUUID: "77777777-7777-7777-7777-777777777777",
            label: "Locked macOS",
            isStub: false,
            version: nil,
            systemVolumeIdentifier: "disk9s1",
            dataVolumeIdentifier: "disk9s5",
            inspectionState: .unreadablePermissionDenied
          )
        ]
      )
      let deniedTopology = Self.makeTopologyWithMiddlePartitions(
        middle: [
          StoragePartition(
            identifier: "disk0s3",
            uuid: "33333333-3333-3333-3333-333333333333",
            contentType: "Apple_APFS",
            offsetBytes: 700_000_000_000,
            sizeBytes: 120_000_000_000
          )
        ],
        extraContainers: [deniedContainer]
      )
      let deniedGate = HostInspectionGate.native(
        observeHelperWork: { .idle },
        detectActiveResize: { .none },
        probeTopology: { deniedTopology },
        inspectHost: { probed in
          AppleSiliconHostInspection(
            identity: AppleMacIdentity(
              model: "MacBookPro18,3",
              chip: "Apple M1 Pro",
              deviceIdentifier: "apple,j314s"
            ),
            eligibility: .requiresSignedCatalog,
            macOSVersion: "Version 15.6",
            powerSource: .ac,
            fileVaultEnabled: probed.fileVaultEnabled,
            storage: probed.apfsStorageInspection
          )
        },
        readFirmware: { firmware },
        fallbackInspectEngine: { _ in
          deniedFallbackCount.increment()
          return HostInspectionGate.EngineInspectionOutput(
            validated: cleanFallbackOutput.validated,
            transcript: cleanFallbackOutput.transcript
          )
        }
      )
      let deniedOutcome = try await deniedGate.run(
        engineUnavailableMessage: "unavailable",
        engineIdentityMismatchMessage: "mismatch"
      )
      guard case .inspected(_, let deniedEngine, _, let deniedFailure) = deniedOutcome else {
        return XCTFail("Expected .inspected with failure, got \(deniedOutcome)")
      }
      XCTAssertEqual(deniedFallbackCount.value, 0)
      XCTAssertNil(deniedEngine)
      XCTAssertNotNil(deniedFailure)

      // Counterexample: initially unmounted secondary OS (`disk0s3`) is mounted by
      // unprivileged Python fallback, which suppresses PermissionError on root-only
      // `SystemVersion.plist`. Post-fallback re-probe observes `.unreadablePermissionDenied`
      // and MUST fail closed instead of accepting the drifting Python transcript!
      let initiallyUnmountedContainer = StorageAPFSContainer(
        containerReference: "disk9",
        containerUUID: "99999999-9999-9999-9999-999999999999",
        physicalStoreIdentifier: "disk0s3",
        physicalStoreUUID: "33333333-3333-3333-3333-333333333333",
        capacityCeilingBytes: 120_000_000_000,
        capacityFreeBytes: 90_000_000_000,
        volumes: [],
        osInstallations: [
          StorageAPFSOSInstallation(
            volumeGroupUUID: "77777777-7777-7777-7777-777777777777",
            label: "Locked macOS",
            isStub: false,
            version: nil,
            systemVolumeIdentifier: "disk9s1",
            dataVolumeIdentifier: "disk9s5",
            inspectionState: .unmountedUnverified
          )
        ]
      )
      let initiallyUnmountedTopology = Self.makeTopologyWithMiddlePartitions(
        middle: [
          StoragePartition(
            identifier: "disk0s3",
            uuid: "33333333-3333-3333-3333-333333333333",
            contentType: "Apple_APFS",
            offsetBytes: 700_000_000_000,
            sizeBytes: 120_000_000_000
          )
        ],
        extraContainers: [initiallyUnmountedContainer]
      )
      let probeCalls = Counter()
      let postFallbackDeniedGate = HostInspectionGate.native(
        observeHelperWork: { .idle },
        detectActiveResize: { .none },
        probeTopology: {
          let call = probeCalls.value
          probeCalls.increment()
          return call == 0 ? initiallyUnmountedTopology : deniedTopology
        },
        inspectHost: { probed in
          AppleSiliconHostInspection(
            identity: AppleMacIdentity(
              model: "MacBookPro18,3",
              chip: "Apple M1 Pro",
              deviceIdentifier: "apple,j314s"
            ),
            eligibility: .requiresSignedCatalog,
            macOSVersion: "Version 15.6",
            powerSource: .ac,
            fileVaultEnabled: probed.fileVaultEnabled,
            storage: probed.apfsStorageInspection
          )
        },
        readFirmware: { firmware },
        fallbackInspectEngine: { _ in
          HostInspectionGate.EngineInspectionOutput(
            validated: cleanFallbackOutput.validated,
            transcript: cleanFallbackOutput.transcript
          )
        }
      )
      let postDeniedOutcome = try await postFallbackDeniedGate.run(
        engineUnavailableMessage: "unavailable",
        engineIdentityMismatchMessage: "mismatch"
      )
      guard case .inspected(_, let postDeniedEngine, _, let postDeniedFailure) = postDeniedOutcome
      else {
        return XCTFail("Expected .inspected failure, got \(postDeniedOutcome)")
      }
      XCTAssertEqual(probeCalls.value, 2)
      XCTAssertNil(postDeniedEngine)
      XCTAssertNotNil(postDeniedFailure)

      // Post-fallback still-unmounted container ALWAYS fails closed — even with
      // low free space (<= 1.5 GB) — matching Phase 3 `LiveMacGeometryObserver`,
      // reporting unverifiedUnmountedOSContainer rather than permission denied.
      XCTAssertThrowsError(
        try NativeInstallPlanner.validatePostFallbackTopology(
          initiallyUnmountedTopology,
          inventory: cleanFallbackOutput.validated.inventory
        )
      ) { error in
        XCTAssertEqual(
          error as? NativePlanningError,
          .unverifiedUnmountedOSContainer(partitionIdentifier: "disk0s3")
        )
      }
      XCTAssertThrowsError(
        try NativeInstallPlanner.validatePostFallbackTopology(
          topology,
          inventory: cleanFallbackOutput.validated.inventory
        )
      ) { error in
        guard case NativePlanningError.unverifiedUnmountedOSContainer = error else {
          return XCTFail("Expected unverifiedUnmountedOSContainer, got \(error)")
        }
      }
    }

    func testRecognizeForInstallAndCompleteInstallsHandlePermissionDeniedStub() throws {
      let stubOffset: UInt64 = 700_000_000_000
      let stubSize: UInt64 = 5_999_951_872
      let espSize: UInt64 = 524_288_000
      let bootSize: UInt64 = 2_147_483_648
      let rootSize: UInt64 = 100_000_000_000

      let deniedStubContainer = StorageAPFSContainer(
        containerReference: "disk4",
        containerUUID: "44444444-4444-4444-8444-444444444444",
        physicalStoreIdentifier: "disk0s3",
        physicalStoreUUID: "33333333-3333-3333-8333-333333333333",
        capacityCeilingBytes: stubSize,
        capacityFreeBytes: stubSize - 21_000_000,
        volumes: [],
        osInstallations: [
          StorageAPFSOSInstallation(
            volumeGroupUUID: "77777777-7777-7777-8777-777777777777",
            label: "Omarchy",
            isStub: false,
            version: nil,
            systemVolumeIdentifier: "disk4s1",
            dataVolumeIdentifier: "disk4s2",
            inspectionState: .unreadablePermissionDenied
          )
        ]
      )
      let stubPart = StoragePartition(
        identifier: "disk0s3",
        uuid: "33333333-3333-3333-8333-333333333333",
        contentType: "Apple_APFS",
        offsetBytes: stubOffset,
        sizeBytes: stubSize
      )

      // 1. Complete 4-partition Omarchy install whose stub is permission-denied
      //    must still be recognized as `.completeInstalls` for install refusal.
      let completeTopology = Self.makeTopologyWithMiddlePartitions(
        middle: [
          stubPart,
          StoragePartition(
            identifier: "disk0s4",
            uuid: "55555555-5555-5555-8555-555555555555",
            contentType: "EFI",
            offsetBytes: stubOffset + stubSize,
            sizeBytes: espSize,
            volumeName: StorageTopology.replaceESPLabel
          ),
          StoragePartition(
            identifier: "disk0s5",
            uuid: "66666666-6666-6666-8666-666666666666",
            contentType: StorageTopology.linuxFilesystemType,
            offsetBytes: stubOffset + stubSize + espSize,
            sizeBytes: bootSize
          ),
          StoragePartition(
            identifier: "disk0s6",
            uuid: "88888888-8888-8888-8888-888888888888",
            contentType: StorageTopology.linuxFilesystemType,
            offsetBytes: stubOffset + stubSize + espSize + bootSize,
            sizeBytes: rootSize
          ),
        ],
        extraContainers: [deniedStubContainer]
      )
      XCTAssertTrue(completeTopology.completeExistingInstalls().isEmpty)
      XCTAssertEqual(
        completeTopology.completeExistingInstalls(includeUnmountedStubCandidates: true).count,
        1
      )
      guard case .completeInstalls(let complete) = completeTopology.recognizeForInstall() else {
        return XCTFail("Expected .completeInstalls for permission-denied Omarchy stub")
      }
      XCTAssertEqual(complete.first?.stubPartition.identifier, "disk0s3")

      // 2. Single prepared 4-volume Omarchy stub left behind without ESP must
      //    be recognized as `.partialInstall` even when permission-denied.
      let partialTopology = Self.makeTopologyWithMiddlePartitions(
        middle: [stubPart],
        extraContainers: [deniedStubContainer]
      )
      guard case .partialInstall(let parts) = partialTopology.recognizeForInstall() else {
        return XCTFail("Expected .partialInstall for standalone permission-denied Omarchy stub")
      }
      XCTAssertEqual(parts.map(\.identifier), ["disk0s3"])
      XCTAssertFalse(partialTopology.removalCanAcceptIncompleteLayout)

      // 3. Half-made 4-volume Omarchy stub plus another leftover APFS partition
      //    is recognized as `.partialInstall`, and `removalCanAcceptIncompleteLayout`
      //    is false because `RemovalLayout.recognize` refuses the extra APFS partition.
      let extraAPFSPart = StoragePartition(
        identifier: "disk0s4",
        uuid: "99999999-9999-4999-8999-999999999999",
        contentType: "Apple_APFS",
        offsetBytes: stubOffset + stubSize,
        sizeBytes: 20_000_000_000
      )
      let extraAPFSContainer = StorageAPFSContainer(
        containerReference: "disk5",
        containerUUID: "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA",
        physicalStoreIdentifier: extraAPFSPart.identifier,
        physicalStoreUUID: extraAPFSPart.uuid,
        capacityCeilingBytes: extraAPFSPart.sizeBytes,
        capacityFreeBytes: extraAPFSPart.sizeBytes - 10_000_000,
        volumes: [
          StorageAPFSVolume(
            identifier: "disk5s1",
            uuid: "BBBBBBBB-BBBB-4BBB-8BBB-BBBBBBBBBBBB",
            name: "Scratch",
            roles: []
          )
        ]
      )
      let partialPlusExtraTopology = Self.makeTopologyWithMiddlePartitions(
        middle: [stubPart, extraAPFSPart],
        extraContainers: [deniedStubContainer, extraAPFSContainer]
      )
      guard case .partialInstall(let extraParts) = partialPlusExtraTopology.recognizeForInstall()
      else {
        return XCTFail("Expected .partialInstall for half-made stub plus extra APFS partition")
      }
      XCTAssertEqual(extraParts.map(\.identifier), ["disk0s3", "disk0s4"])
      XCTAssertFalse(partialPlusExtraTopology.removalCanAcceptIncompleteLayout)
    }

    func testBareStubWithSingleUngroupedUpdateRecognizedAsBareStubWhileRemovalStaysStrict() throws {
      let stubPart = StoragePartition(
        identifier: "disk0s3",
        uuid: "33333333-3333-4333-8333-333333333333",
        contentType: "Apple_APFS",
        offsetBytes: 700_000_000_000,
        sizeBytes: FirmwareCatalog.defaultStubSizeBytes
      )
      let primary = StorageAPFSVolume(
        identifier: "disk4s1",
        uuid: "55555555-5555-4555-8555-555555555555",
        name: "Omarchy",
        roles: []
      )
      let update = StorageAPFSVolume(
        identifier: "disk4s2",
        uuid: "66666666-6666-4666-8666-666666666666",
        name: "Update",
        roles: ["Update"]
      )

      // Both volume orderings and empty role strings are recognized as .bareStub
      // (preventing Welcome from treating the leftover container as .clean and
      // shrinking macOS a second time), while RemovalLayout stays strict until
      // the Removal follow-up lands.
      for volumes in [
        [primary, update],
        [update, primary],
        [
          StorageAPFSVolume(
            identifier: "disk4s1", uuid: primary.uuid, name: "Omarchy", roles: [""]),
          StorageAPFSVolume(
            identifier: "disk4s2", uuid: update.uuid, name: "Update", roles: ["", "Update"]),
        ],
      ] {
        let container = StorageAPFSContainer(
          containerReference: "disk4",
          containerUUID: "44444444-4444-4444-8444-444444444444",
          physicalStoreIdentifier: "disk0s3",
          physicalStoreUUID: stubPart.uuid,
          capacityCeilingBytes: stubPart.sizeBytes,
          capacityFreeBytes: stubPart.sizeBytes - 10_000_000,
          volumes: volumes
        )
        let topology = Self.makeTopologyWithMiddlePartitions(
          middle: [stubPart],
          extraContainers: [container]
        )
        guard case .bareStub(let recognizedPart, let volumeName) = topology.recognizeForInstall()
        else {
          return XCTFail("Expected .bareStub for bare stub with one ungrouped Update volume")
        }
        XCTAssertEqual(recognizedPart.identifier, "disk0s3")
        XCTAssertEqual(volumeName, "Omarchy")
        XCTAssertFalse(topology.removalCanAcceptIncompleteLayout)
      }

      // Two Update volumes or a grouped Update volume are NOT matched as a bare
      // stub, but still classify as .partialInstall so Welcome blocks another
      // shrink while automatic Remove stays disabled.
      let secondUpdate = StorageAPFSVolume(
        identifier: "disk4s3",
        uuid: "77777777-7777-4777-8777-777777777777",
        name: "Update",
        roles: ["Update"]
      )
      let groupedUpdate = StorageAPFSVolume(
        identifier: "disk4s2",
        uuid: update.uuid,
        name: "Update",
        roles: ["Update"],
        volumeGroupUUID: "99999999-9999-4999-8999-999999999999"
      )
      for invalidVolumes in [[primary, update, secondUpdate], [primary, groupedUpdate]] {
        let container = StorageAPFSContainer(
          containerReference: "disk4",
          containerUUID: "44444444-4444-4444-8444-444444444444",
          physicalStoreIdentifier: "disk0s3",
          physicalStoreUUID: stubPart.uuid,
          capacityCeilingBytes: stubPart.sizeBytes,
          capacityFreeBytes: stubPart.sizeBytes - 10_000_000,
          volumes: invalidVolumes
        )
        let topology = Self.makeTopologyWithMiddlePartitions(
          middle: [stubPart],
          extraContainers: [container]
        )
        XCTAssertEqual(topology.recognizeForInstall(), .partialInstall(partitions: [stubPart]))
        XCTAssertFalse(topology.removalCanAcceptIncompleteLayout)
      }
    }

    // MARK: - Helpers

    private func fixtureDirectory(_ relative: String) throws -> URL {
      let url = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .appendingPathComponent("Fixtures", isDirectory: true)
        .appendingPathComponent(relative, isDirectory: true)
      guard FileManager.default.fileExists(atPath: url.path) else {
        throw NSError(domain: "StorageTopologyTests", code: 1)
      }
      return url
    }

    static func makeTopologyWithMiddlePartitions(
      middle: [StoragePartition],
      extraContainers: [StorageAPFSContainer]
    ) -> StorageTopology {
      let diskSize: UInt64 = 1_000_000_000_000
      let isc = StoragePartition(
        identifier: "disk0s1",
        uuid: "11111111-1111-1111-1111-111111111111",
        contentType: "Apple_APFS_ISC",
        offsetBytes: 24_576,
        sizeBytes: 524_288_000
      )
      let macOSSize: UInt64 = 699_000_000_000
      let macOS = StoragePartition(
        identifier: "disk0s2",
        uuid: "22222222-2222-2222-2222-222222222222",
        contentType: "Apple_APFS",
        offsetBytes: 524_312_576,
        sizeBytes: macOSSize
      )
      let recovery = StoragePartition(
        identifier: "disk0s7",
        uuid: "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
        contentType: "Apple_APFS_Recovery",
        offsetBytes: 994_000_000_000,
        sizeBytes: 5_368_664_064
      )
      let macOSContainer = StorageAPFSContainer(
        containerReference: "disk3",
        containerUUID: "CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC",
        physicalStoreIdentifier: "disk0s2",
        physicalStoreUUID: macOS.uuid,
        capacityCeilingBytes: macOSSize,
        capacityFreeBytes: 400_000_000_000,
        volumes: [
          StorageAPFSVolume(
            identifier: "disk3s1",
            uuid: "D1111111-1111-1111-1111-111111111111",
            name: "Macintosh HD",
            roles: ["System"],
            capacityInUseBytes: 15_000_000_000,
            volumeGroupUUID: "E1111111-1111-1111-1111-111111111111"
          ),
          StorageAPFSVolume(
            identifier: "disk3s5",
            uuid: "D2222222-2222-2222-2222-222222222222",
            name: "Data",
            roles: ["Data"],
            capacityInUseBytes: 280_000_000_000,
            volumeGroupUUID: "E1111111-1111-1111-1111-111111111111"
          ),
          StorageAPFSVolume(
            identifier: "disk3s2",
            uuid: "D3333333-3333-3333-3333-333333333333",
            name: "Preboot",
            roles: ["Preboot"]
          ),
          StorageAPFSVolume(
            identifier: "disk3s3",
            uuid: "D4444444-4444-4444-4444-444444444444",
            name: "Recovery",
            roles: ["Recovery"]
          ),
        ],
        volumeGroups: [
          StorageAPFSVolumeGroup(
            uuid: "E1111111-1111-1111-1111-111111111111",
            systemVolumeIdentifier: "disk3s1",
            dataVolumeIdentifier: "disk3s5"
          )
        ],
        osInstallations: [
          StorageAPFSOSInstallation(
            volumeGroupUUID: "E1111111-1111-1111-1111-111111111111",
            label: "Macintosh HD",
            isStub: false,
            version: "15.6",
            systemVolumeIdentifier: "disk3s1",
            dataVolumeIdentifier: "disk3s5"
          )
        ],
        resizeLimits: APFSResizeLimits(
          minimumPreferredSizeBytes: 310_000_000_000,
          minimumNoGuardSizeBytes: 300_000_000_000,
          currentSizeBytes: macOSSize,
          maximumSizeBytes: macOSSize
        )
      )
      return StorageTopology(
        diskIdentifier: "disk0",
        deviceTreePath: "IODeviceTree:/arm-io/ans",
        diskSizeBytes: diskSize,
        contentScheme: "GUID_partition_scheme",
        isInternal: true,
        isPhysical: true,
        fileVaultEnabled: true,
        macOSContainerIdentifier: "disk3",
        macOSContainerUUID: macOSContainer.containerUUID,
        macOSPhysicalStoreIdentifier: "disk0s2",
        macOSPhysicalStoreUUID: macOS.uuid,
        macOSContainerSizeBytes: macOSSize,
        macOSContainerCeilingBytes: macOSSize,
        macOSContainerFreeBytes: 400_000_000_000,
        macOSPhysicalStoreSizeBytes: macOSSize,
        macOSResizeLimits: macOSContainer.resizeLimits!,
        partitions: [isc, macOS] + middle + [recovery],
        containers: [macOSContainer] + extraContainers
      )
    }
  }

  private struct StubMountedSystemInspector: MountedSystemVolumeInspecting {
    let libraryStates: [String: MountedSystemLibraryState]
    let versionResults: [String: MountedSystemVersionResult]

    func libraryState(atMountPoint mountPoint: String) -> MountedSystemLibraryState {
      libraryStates[mountPoint] ?? .absent
    }

    func productVersionResult(atMountPoint mountPoint: String) -> MountedSystemVersionResult {
      versionResults[mountPoint] ?? .notFound
    }
  }

  private final class OverrideFixtureRunner: StorageTopologyCommandRunning, @unchecked Sendable {
    private let base: RecordingFixtureRunner
    private let override: @Sendable (StorageTopologyCommand, Data) throws -> Data

    init(
      directory: URL,
      override: @escaping @Sendable (StorageTopologyCommand, Data) throws -> Data
    ) {
      self.base = RecordingFixtureRunner(directory: directory)
      self.override = override
    }

    func run(_ command: StorageTopologyCommand) throws -> Data {
      let raw = try base.run(command)
      return try override(command, raw)
    }
  }

  private final class RecordingFixtureRunner: StorageTopologyCommandRunning, @unchecked Sendable {
    private let directory: URL
    private let lock = NSLock()
    private var commands = [StorageTopologyCommand]()

    init(directory: URL) {
      self.directory = directory
    }

    var recordedCommands: [StorageTopologyCommand] {
      lock.withLock { commands }
    }

    func run(_ command: StorageTopologyCommand) throws -> Data {
      lock.withLock { commands.append(command) }
      let file: URL
      switch command {
      case .rootDiskInfo:
        file = directory.appendingPathComponent("info-root.plist")
      case .internalPhysicalDisks:
        file = directory.appendingPathComponent("list.plist")
      case .diskInfo(let disk):
        file = directory.appendingPathComponent("info/\(disk.rawValue).plist")
      case .partitionInfo(let part):
        file = directory.appendingPathComponent("info/\(part.rawValue).plist")
      case .apfsListAll:
        file = directory.appendingPathComponent("apfs-list.plist")
      case .apfsListVolumeGroupsAll:
        file = directory.appendingPathComponent("apfs-volumegroups.plist")
      case .apfsResizeLimits:
        let candidate = directory.appendingPathComponent("macos-limits.plist")
        if FileManager.default.fileExists(atPath: candidate.path) {
          file = candidate
        } else {
          return try PropertyListSerialization.data(
            fromPropertyList: [
              "MinimumSizePreferred": 200_000_000_000,
              "MinimumSizeNoGuard": 190_000_000_000,
            ],
            format: .xml,
            options: 0
          )
        }
      case .apfsListSnapshots:
        return try PropertyListSerialization.data(
          fromPropertyList: ["Snapshots": []],
          format: .xml,
          options: 0
        )
      }
      return try Data(contentsOf: file)
    }
  }

  private final class RecordingMacCommandRunner: ReadOnlyMacCommandRunning, @unchecked Sendable {
    private let lock = NSLock()
    private var commands = [ReadOnlyMacCommand]()
    private let handler: @Sendable (ReadOnlyMacCommand) throws -> Data

    init(handler: @escaping @Sendable (ReadOnlyMacCommand) throws -> Data) {
      self.handler = handler
    }

    var recorded: [ReadOnlyMacCommand] {
      lock.withLock { commands }
    }

    func run(_ command: ReadOnlyMacCommand) throws -> Data {
      lock.withLock { commands.append(command) }
      return try handler(command)
    }
  }

  private final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    func increment() { lock.withLock { count += 1 } }
    var value: Int { lock.withLock { count } }
  }

  private final class Box<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: T?
    func set(_ value: T) { lock.withLock { stored = value } }
    func get() -> T? { lock.withLock { stored } }
  }
#endif
