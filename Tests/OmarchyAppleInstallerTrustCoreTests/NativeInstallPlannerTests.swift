#if os(macOS)
  import CryptoKit
  import Foundation
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  final class NativeInstallPlannerTests: XCTestCase {
    private static let gib: UInt64 = 1_073_741_824
    private static let mib: UInt64 = 1_048_576
    private static let gb: UInt64 = 1_000_000_000

    // MARK: - Firmware Eligibility, IOKit Parsing & Metadata Hardening (B4, Medium 3)

    func testFirmwareVersionKeyMatchesUpstreamSplitVerSemantics() throws {
      XCTAssertEqual(
        try FirmwareVersionKey.compare(
          try FirmwareVersionKey("mBoot-18000.161.10"),
          try FirmwareVersionKey("iBoot-11881.140.96")
        ),
        .orderedDescending
      )
      XCTAssertEqual(
        try FirmwareVersionKey.compare(
          try FirmwareVersionKey("26.6.2"),
          try FirmwareVersionKey("26.6")
        ),
        .orderedDescending
      )
      XCTAssertEqual(
        try FirmwareVersionKey.compare(
          try FirmwareVersionKey("26.0.0 beta 1"),
          try FirmwareVersionKey("26.0.0")
        ),
        .orderedAscending
      )
      XCTAssertThrowsError(
        try FirmwareVersionKey.compare(
          try FirmwareVersionKey("15.0"),
          try FirmwareVersionKey("iBoot-1000")
        )
      ) { error in
        XCTAssertEqual(error as? FirmwareVersionError, .incomparableComponents)
      }
    }

    func testIOKitFirmwareParsersEnforceExact4ByteChipIDAlignmentSafetyAndStrictASCII() {
      // Exact 4-byte little-endian chip-id succeeds even from an unaligned Data slice.
      let padded = Data([0xFF, 0x00, 0x60, 0x00, 0x00, 0xAA])
      let unalignedSlice = padded[1..<5]
      XCTAssertEqual(IOKitHostFirmwareReader.parseChipID(unalignedSlice), 0x6000)

      // Short or oversized chip-id data is rejected (strict 4-byte check).
      XCTAssertNil(IOKitHostFirmwareReader.parseChipID(Data([0x00, 0x60])))
      XCTAssertNil(
        IOKitHostFirmwareReader.parseChipID(Data([0x00, 0x60, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]))
      )

      // `compatible` list parser requires NUL termination and strict printable ASCII across
      // EVERY NUL-delimited element (never silently ignoring trailing non-ASCII garbage!).
      XCTAssertEqual(
        IOKitHostFirmwareReader.parseNULTerminatedASCIIList(
          Data("K116cAP\0Mac17,10\0AppleARM\0".utf8)
        ),
        ["K116cAP", "Mac17,10", "AppleARM"]
      )
      XCTAssertNil(IOKitHostFirmwareReader.parseNULTerminatedASCIIList(Data("j314sap".utf8)))
      XCTAssertNil(IOKitHostFirmwareReader.parseNULTerminatedASCIIList(Data([0x00])))
      XCTAssertNil(
        IOKitHostFirmwareReader.parseNULTerminatedASCIIList(
          Data([0x6A, 0x33, 0x31, 0x34, 0x00, 0xFF, 0x00])
        )
      )
      XCTAssertNil(
        IOKitHostFirmwareReader.parseNULTerminatedASCIIList(Data("j314sap\0\0AppleARM\0".utf8))
      )

      // `system-firmware-version` single-string parser requires NUL termination, rejects
      // embedded NULs, control chars, and non-ASCII bytes.
      XCTAssertEqual(
        IOKitHostFirmwareReader.parseNULTerminatedASCIIString(Data("mBoot-18000.161.10\0".utf8)),
        "mBoot-18000.161.10"
      )
      XCTAssertNil(
        IOKitHostFirmwareReader.parseNULTerminatedASCIIString(Data("mBoot-18000.161.10".utf8))
      )
      XCTAssertNil(
        IOKitHostFirmwareReader.parseNULTerminatedASCIIString(Data("mBoot\0extra\0".utf8))
      )
      XCTAssertNil(
        IOKitHostFirmwareReader.parseNULTerminatedASCIIString(Data([0x6D, 0x80, 0x00]))
      )
      XCTAssertNil(IOKitHostFirmwareReader.parseNULTerminatedASCIIString(Data("mBoot\n1\0".utf8)))
    }

    func testFirmwareCatalogCoversAllBoardFamiliesAndRefusesUnsupportedBoards() throws {
      let catalog = FirmwareCatalog.current
      let edgeFW = ["13.5", "14.8.3", "26.6.2"]

      let m1Pro = Self.firmware(deviceClass: "j314sap", chipID: 0x6000)
      XCTAssertTrue(catalog.isSupported(host: m1Pro))
      XCTAssertEqual(
        try catalog.defaultIPSW(host: m1Pro, supportedFirmware: edgeFW)?.version,
        "13.5"
      )
      XCTAssertEqual(
        catalog.stubSizeBytes(host: m1Pro, supportedFirmware: edgeFW),
        FirmwareCatalog.macOS26StubSizeBytes
      )

      let m2Air = Self.firmware(deviceClass: "j413ap", chipID: 0x8112)
      XCTAssertTrue(catalog.isSupported(host: m2Air))
      XCTAssertEqual(
        try catalog.defaultIPSW(host: m2Air, supportedFirmware: edgeFW)?.version,
        "13.5"
      )

      let m3Air = Self.firmware(deviceClass: "j613ap", chipID: 0x8122)
      XCTAssertEqual(
        try catalog.defaultIPSW(host: m3Air, supportedFirmware: edgeFW)?.version,
        "14.8.3"
      )
      XCTAssertEqual(
        catalog.stubSizeBytes(host: m3Air, supportedFirmware: edgeFW),
        FirmwareCatalog.macOS26StubSizeBytes
      )
      XCTAssertEqual(
        try catalog.defaultIPSW(host: m3Air, supportedFirmware: ["26.6.2"])?.version,
        "26.6.2"
      )
      XCTAssertEqual(
        catalog.stubSizeBytes(host: m3Air, supportedFirmware: ["26.6.2"]),
        FirmwareCatalog.macOS26StubSizeBytes
      )
      let m3AirUnreadableSFR = HostFirmwareProfile(
        deviceClass: "j613ap",
        chipID: 0x8122,
        systemFirmwareVersion: "mBoot-18000.161.10",
        macOSVersion: "26.6.2",
        sfrRestoreVersion: nil
      )
      XCTAssertEqual(
        catalog.stubSizeBytes(host: m3AirUnreadableSFR, supportedFirmware: ["26.6.2"]),
        FirmwareCatalog.macOS26StubSizeBytes
      )

      let m4Pro = Self.firmware(deviceClass: "j616sap", chipID: 0x6040)
      XCTAssertTrue(catalog.isSupported(host: m4Pro))
      XCTAssertEqual(
        try catalog.defaultIPSW(host: m4Pro, supportedFirmware: edgeFW)?.version,
        "26.6.2"
      )
      XCTAssertEqual(
        catalog.stubSizeBytes(host: m4Pro, supportedFirmware: edgeFW),
        FirmwareCatalog.macOS26StubSizeBytes
      )

      let neo = Self.firmware(deviceClass: "j700ap", chipID: 0x8140)
      XCTAssertTrue(catalog.isSupported(host: neo))
      XCTAssertEqual(
        catalog.stubSizeBytes(host: neo, supportedFirmware: ["13.5", "14.8.3"]),
        FirmwareCatalog.macOS26StubSizeBytes
      )

      let oldNeo = HostFirmwareProfile(
        deviceClass: "j700ap",
        chipID: 0x8140,
        systemFirmwareVersion: "mBoot-18000.161.9",
        macOSVersion: "26.6",
        sfrRestoreVersion: "25.7.72.0.0,0"
      )
      let (minver, avail) = try catalog.availableIPSWs(
        host: oldNeo, supportedFirmware: edgeFW
      )
      XCTAssertThrowsError(try catalog.requireAvailable(minver: minver, available: avail)) {
        XCTAssertEqual(
          $0 as? FirmwareEligibilityError,
          .systemFirmwareOlderThanMacOS("26.6.2")
        )
      }

      let m5Air2651 = HostFirmwareProfile(
        deviceClass: "j815ap",
        chipID: 0x8142,
        systemFirmwareVersion: "mBoot-18000.120.36",
        macOSVersion: "26.5.1",
        sfrRestoreVersion: "25.6.80.0.0,0"
      )
      XCTAssertEqual(
        try catalog.defaultIPSW(
          host: m5Air2651, supportedFirmware: ["26.5.1", "26.6.2"]
        )?.version,
        "26.5.1"
      )
      let m5Pro = HostFirmwareProfile(
        deviceClass: "j714sap",
        chipID: 0x6050,
        systemFirmwareVersion: "mBoot-20457.41.3",
        macOSVersion: "27.2",
        sfrRestoreVersion: "26.2.123.0.0,0"
      )
      XCTAssertEqual(
        try catalog.defaultIPSW(host: m5Pro, supportedFirmware: ["26.6.2", "27.2"])?.version,
        "27.2"
      )

      XCTAssertTrue(
        catalog.isSupported(host: Self.firmware(deviceClass: "j575dap", chipID: 0x6032)))
      XCTAssertTrue(
        catalog.isSupported(host: Self.firmware(deviceClass: "k116cap", chipID: 0x6050)))
      XCTAssertFalse(
        catalog.isSupported(host: Self.firmware(deviceClass: "j999zap", chipID: 0x9999)))
    }

    func testFirmwareCatalogMatchesLockedRuntimePatchTablesWithoutDrift() throws {
      let patchPath = Self.repoRoot.appendingPathComponent(
        "Engine/patches/0001-omarchy-engine-runtime.patch"
      ).path
      let script = """
        import json, re, sys
        from pathlib import Path
        main = Path(sys.argv[1]).read_text().split("diff --git a/src/main.py")[1].split("diff --git")[0]
        chips = {int(c, 16): v for c, v in re.findall(r'^\\+    (0x[0-9a-f]{4}): "([0-9.]+)",', main, re.M)}
        devices = dict(re.findall(r'^\\+    "([jk][0-9]+[a-z]*ap)": +Device\\("([0-9.]+)", False\\),', main, re.M))
        ipsw_versions = re.findall(r'^\\+    IPSW\\("([0-9.]+)",', main, re.M)
        print(json.dumps({"chips": chips, "devices": devices, "ipsw_versions": ipsw_versions}))
        """
      let output = try Self.runPython310(script: script, arguments: [patchPath])
      let parsed = try XCTUnwrap(
        try JSONSerialization.jsonObject(with: output) as? [String: Any]
      )
      let patchedChips = try XCTUnwrap(parsed["chips"] as? [String: String])
      let patchedDevices = try XCTUnwrap(parsed["devices"] as? [String: String])
      let patchedIPSWs = try XCTUnwrap(parsed["ipsw_versions"] as? [String])

      let catalog = FirmwareCatalog.current
      for (chipKey, expectedVersion) in patchedChips {
        let chipID = try XCTUnwrap(UInt32(chipKey))
        XCTAssertEqual(catalog.chipMinimumVersions[chipID], expectedVersion)
      }
      for (board, expectedVersion) in patchedDevices {
        XCTAssertEqual(catalog.devices[board]?.minimumVersion, expectedVersion)
      }
      let legacyPatched = patchedIPSWs.filter { $0 != "27.2" }
      let legacyCatalog = catalog.ipswVersions.filter { $0.version != "27.2" }.map(\.version)
      XCTAssertEqual(Array(legacyCatalog.prefix(legacyPatched.count)), legacyPatched)
      XCTAssertTrue(
        catalog.ipswVersions.contains { $0.version == "27.2" && $0.pin?.build == "26B123" })
    }

    func testMetadataLoaderEnforcesPythonParityLimitsPermissionsExactKeysAndDeviceFilters() throws {
      let jsonURL = Self.repoRoot.appendingPathComponent("Engine/installer_data.json")
      let parsed = try InstallerPayloadMetadata.load(from: jsonURL)
      XCTAssertEqual(parsed, InstallerPayloadMetadata.bundledDefault)

      let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("meta-hardening-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: tempDir) }

      // 1. Reject extra top-level keys (must be exact `{"os_list"}`).
      let extraKeyJSON = """
        {"os_list":[{"omarchy_target":"apple-silicon-full-os","default_os_name":"Omarchy","partitions":[{"name":"Root","type":"Linux","size":"32GiB","expand":true}]}],"extra":1}
        """
      XCTAssertThrowsError(try InstallerPayloadMetadata.parse(Data(extraKeyJSON.utf8))) {
        guard case NativePlanningError.invalidMetadata = $0 else {
          return XCTFail("Expected invalidMetadata, got \($0)")
        }
      }

      // 2. Reject oversized file (> 65,536 bytes).
      let oversizedURL = tempDir.appendingPathComponent("oversized.json")
      try Data(repeating: 0x20, count: 65_537).write(to: oversizedURL)
      try FileManager.default.setAttributes(
        [.posixPermissions: 0o644], ofItemAtPath: oversizedURL.path)
      XCTAssertThrowsError(try InstallerPayloadMetadata.load(from: oversizedURL)) {
        guard case NativePlanningError.invalidMetadata = $0 else {
          return XCTFail("Expected invalidMetadata, got \($0)")
        }
      }

      // 3. Reject group-writable metadata file (`0o664`).
      let writableURL = tempDir.appendingPathComponent("writable.json")
      try Data(contentsOf: jsonURL).write(to: writableURL)
      try FileManager.default.setAttributes(
        [.posixPermissions: 0o664], ofItemAtPath: writableURL.path)
      XCTAssertThrowsError(try InstallerPayloadMetadata.load(from: writableURL)) {
        guard case NativePlanningError.invalidMetadata = $0 else {
          return XCTFail("Expected invalidMetadata, got \($0)")
        }
      }

      // 4. Parse & enforce exact case-sensitive `allowed_device_classes` and
      //    `excluded_device_classes` (matching `omarchy_asahi.py:1598-1602`).
      let filteredJSON = """
        {
          "os_list": [{
            "omarchy_target": "apple-silicon-full-os",
            "default_os_name": "Omarchy",
            "supported_fw": ["13.5", "26.6.2"],
            "allowed_device_classes": ["j314sap", "j616sap"],
            "excluded_device_classes": ["j616sap"],
            "partitions": [
              {"name": "EFI", "type": "EFI", "size": "524288000B"},
              {"name": "Boot", "type": "Linux", "size": "2GiB"},
              {"name": "Root", "type": "Linux", "size": "32GiB", "expand": true}
            ]
          }]
        }
        """
      let filtered = try InstallerPayloadMetadata.parse(Data(filteredJSON.utf8))
      XCTAssertNoThrow(try filtered.validateDeviceQualification(deviceClass: "j314sap"))
      XCTAssertThrowsError(try filtered.validateDeviceQualification(deviceClass: "j616sap")) {
        XCTAssertEqual($0 as? NativePlanningError, .imageNotQualifiedForDevice("j616sap"))
      }
      XCTAssertThrowsError(try filtered.validateDeviceQualification(deviceClass: "j700ap")) {
        XCTAssertEqual($0 as? NativePlanningError, .imageNotQualifiedForDevice("j700ap"))
      }
      // Exact case-sensitive membership: uppercase `"J314SAP"` in metadata does NOT match
      // lowercase host device class `"j314sap"` (matching Python `board not in allowed`).
      let upperCaseAllowed = InstallerPayloadMetadata(
        defaultOSName: "Omarchy",
        supportedFirmware: ["13.5"],
        partitions: InstallerPayloadMetadata.bundledDefault.partitions,
        allowedDeviceClasses: ["J314SAP"]
      )
      XCTAssertThrowsError(try upperCaseAllowed.validateDeviceQualification(deviceClass: "j314sap"))
      {
        XCTAssertEqual($0 as? NativePlanningError, .imageNotQualifiedForDevice("j314sap"))
      }
    }

    func testResizeMetricsAcceptHigherNoGuardWithGuardrailAndRejectInconsistentSizes() throws {
      let firmware = Self.firmware(deviceClass: "j314sap", chipID: 0x6000)
      let planner = NativeInstallPlanner()
      let baseBundle = try RawDiskutilBundle.cleanDisk(
        diskGB: 512, macOSFreeGB: 200, macOSVersion: firmware.macOSVersion
      )
      let baseTopology = try baseBundle.probeTopology(macOSVersion: firmware.macOSVersion)
      let macOSContainer = try XCTUnwrap(baseTopology.macOSContainer)
      let baseLimits = try XCTUnwrap(macOSContainer.resizeLimits)

      // 1. `MinimumSizeNoGuard > MinimumSizePreferred` (still `<= totalBytes`) is accepted per
      //    `omarchy_asahi.py:1885-1899`, preserves `omarchy_planner.py` `layout_digest` parity,
      //    and `noGuardAdditionalReserveBytes` guards the planned resize against crossing `noGuard`.
      let higherNoGuard = baseLimits.minimumPreferredSizeBytes + 50 * Self.gb
      let higherLimits = APFSResizeLimits(
        minimumPreferredSizeBytes: baseLimits.minimumPreferredSizeBytes,
        minimumNoGuardSizeBytes: higherNoGuard,
        currentSizeBytes: macOSContainer.capacityCeilingBytes,
        containerCurrentSizeBytes: macOSContainer.capacityCeilingBytes
      )
      let higherContainer = StorageAPFSContainer(
        containerReference: macOSContainer.containerReference,
        containerUUID: macOSContainer.containerUUID,
        physicalStoreIdentifier: macOSContainer.physicalStoreIdentifier,
        physicalStoreUUID: macOSContainer.physicalStoreUUID,
        capacityCeilingBytes: macOSContainer.capacityCeilingBytes,
        capacityFreeBytes: macOSContainer.capacityFreeBytes,
        volumes: macOSContainer.volumes,
        volumeGroups: macOSContainer.volumeGroups,
        osInstallations: macOSContainer.osInstallations,
        resizeLimits: higherLimits
      )
      let higherTopology = StorageTopology(
        diskIdentifier: baseTopology.diskIdentifier,
        diskSizeBytes: baseTopology.diskSizeBytes,
        isInternal: true,
        fileVaultEnabled: true,
        macOSContainerIdentifier: baseTopology.macOSContainerIdentifier,
        macOSContainerUUID: baseTopology.macOSContainerUUID,
        macOSPhysicalStoreIdentifier: baseTopology.macOSPhysicalStoreIdentifier,
        macOSPhysicalStoreUUID: baseTopology.macOSPhysicalStoreUUID,
        macOSContainerSizeBytes: baseTopology.macOSContainerSizeBytes,
        macOSContainerCeilingBytes: baseTopology.macOSContainerCeilingBytes,
        macOSContainerFreeBytes: baseTopology.macOSContainerFreeBytes,
        macOSPhysicalStoreSizeBytes: baseTopology.macOSPhysicalStoreSizeBytes,
        macOSResizeLimits: higherLimits,
        partitions: baseTopology.partitions,
        containers: [higherContainer]
      )
      let inspectedHigher = try planner.inspect(topology: higherTopology, firmware: firmware)
      let higherCandidate = try XCTUnwrap(inspectedHigher.validated.inventory?.candidates.first)
      let extraReserve = planner.noGuardAdditionalReserveBytes(
        for: higherTopology,
        sourceIdentifier: higherCandidate.sourceIdentifier,
        plannedMinimumContainerBytes: higherCandidate.minimumContainerBytes
      )
      XCTAssertGreaterThan(extraReserve, 0)
      let rec = try InstallerAllocationRecommendation(
        inventory: try XCTUnwrap(inspectedHigher.validated.inventory),
        reservedBytes: extraReserve
      )
      let resultingContainerSize = higherCandidate.lengthBytes - rec.maximumBytes
      XCTAssertGreaterThanOrEqual(resultingContainerSize, higherLimits.effectiveMinimumSizeBytes)

      // 2. Out-of-range `MinimumSizeNoGuard > totalBytes`, mismatched `CurrentSize`, and
      //    mismatched `ContainerCurrentSize` fail closed with `.inconsistentResizeMetrics`.
      let badCases: [APFSResizeLimits] = [
        APFSResizeLimits(
          minimumPreferredSizeBytes: baseLimits.minimumPreferredSizeBytes,
          minimumNoGuardSizeBytes: macOSContainer.capacityCeilingBytes + 1,
          currentSizeBytes: macOSContainer.capacityCeilingBytes,
          containerCurrentSizeBytes: macOSContainer.capacityCeilingBytes
        ),
        APFSResizeLimits(
          minimumPreferredSizeBytes: baseLimits.minimumPreferredSizeBytes,
          minimumNoGuardSizeBytes: baseLimits.minimumNoGuardSizeBytes,
          currentSizeBytes: macOSContainer.capacityCeilingBytes - 4_096,
          containerCurrentSizeBytes: macOSContainer.capacityCeilingBytes
        ),
        APFSResizeLimits(
          minimumPreferredSizeBytes: baseLimits.minimumPreferredSizeBytes,
          minimumNoGuardSizeBytes: baseLimits.minimumNoGuardSizeBytes,
          currentSizeBytes: macOSContainer.capacityCeilingBytes,
          containerCurrentSizeBytes: macOSContainer.capacityCeilingBytes - 4_096
        ),
      ]
      for limits in badCases {
        let modifiedContainer = StorageAPFSContainer(
          containerReference: macOSContainer.containerReference,
          containerUUID: macOSContainer.containerUUID,
          physicalStoreIdentifier: macOSContainer.physicalStoreIdentifier,
          physicalStoreUUID: macOSContainer.physicalStoreUUID,
          capacityCeilingBytes: macOSContainer.capacityCeilingBytes,
          capacityFreeBytes: macOSContainer.capacityFreeBytes,
          volumes: macOSContainer.volumes,
          volumeGroups: macOSContainer.volumeGroups,
          osInstallations: macOSContainer.osInstallations,
          resizeLimits: limits
        )
        let badTopology = StorageTopology(
          diskIdentifier: baseTopology.diskIdentifier,
          diskSizeBytes: baseTopology.diskSizeBytes,
          isInternal: true,
          fileVaultEnabled: true,
          macOSContainerIdentifier: baseTopology.macOSContainerIdentifier,
          macOSContainerUUID: baseTopology.macOSContainerUUID,
          macOSPhysicalStoreIdentifier: baseTopology.macOSPhysicalStoreIdentifier,
          macOSPhysicalStoreUUID: baseTopology.macOSPhysicalStoreUUID,
          macOSContainerSizeBytes: baseTopology.macOSContainerSizeBytes,
          macOSContainerCeilingBytes: baseTopology.macOSContainerCeilingBytes,
          macOSContainerFreeBytes: baseTopology.macOSContainerFreeBytes,
          macOSPhysicalStoreSizeBytes: baseTopology.macOSPhysicalStoreSizeBytes,
          macOSResizeLimits: limits,
          partitions: baseTopology.partitions,
          containers: [modifiedContainer]
        )
        XCTAssertThrowsError(try planner.inspect(topology: badTopology, firmware: firmware)) {
          guard case NativePlanningError.inconsistentResizeMetrics = $0 else {
            return XCTFail("Expected inconsistentResizeMetrics, got \($0)")
          }
          let notice = NativeInstallPlanner.engineFailureNotice(for: $0)
          XCTAssertEqual(notice?.reason, .inconsistentMacOSResizeMetrics)
        }
      }
    }

    func testSizeParserMatchesUpstreamPSize() {
      XCTAssertEqual(InstallerPayloadMetadata.parseSize("524288000B"), 524_288_000)
      XCTAssertEqual(InstallerPayloadMetadata.parseSize("2.5GB"), 2_500_000_000)
      XCTAssertEqual(InstallerPayloadMetadata.parseSize("6GB"), 6_000_000_000)
      XCTAssertEqual(InstallerPayloadMetadata.parseSize("1MiB"), 1_048_576)
      XCTAssertEqual(InstallerPayloadMetadata.parseSize("32GiB"), 34_359_738_368)
      XCTAssertNil(InstallerPayloadMetadata.parseSize(""))
      XCTAssertNil(InstallerPayloadMetadata.parseSize("not-a-size"))
    }

    // MARK: - Default Native Plan Preparation Coordinator (Zero Engine Tarball Unpack)

    func testDefaultInstallerPlanPreparationCoordinatorPlansNativelyWithoutEngineFile()
      async throws
    {
      let firmware = Self.firmware(deviceClass: "j314sap", chipID: 0x6000)
      let bundle = try RawDiskutilBundle.cleanDisk(
        diskGB: 512, macOSFreeGB: 250, macOSVersion: firmware.macOSVersion
      )
      let topology = try bundle.probeTopology(macOSVersion: firmware.macOSVersion)
      let inspected = try NativeInstallPlanner().inspect(topology: topology, firmware: firmware)
      let inventory = try XCTUnwrap(inspected.validated.inventory)
      let recommendation = try InstallerAllocationRecommendation(
        inventory: inventory,
        reservedBytes: 8 * Self.gib
      )

      let privateKey = Curve25519.Signing.PrivateKey()
      let publicKey = privateKey.publicKey.rawRepresentation
      let trustRoot = try AppOwnedTrustRoot(
        rawRepresentation: publicKey,
        expectedFingerprint: SHA256Digest(hashing: publicKey).rawValue
      )
      let engineDigest = "sha256:" + String(repeating: "a", count: 64)
      let metadataDigest = "sha256:" + String(repeating: "b", count: 64)
      let payloadDigest = "sha256:" + String(repeating: "c", count: 64)
      let validationTime = Date(timeIntervalSince1970: 1_800_000_000)
      let catalogPayload = try Self.makeCatalogPayload(
        deviceIdentifier: "apple,j314s",
        engineVersion: "v0.9.2-omarchy.20261216.12a0cadddbbd",
        engineDigest: engineDigest,
        metadataDigest: metadataDigest,
        payloadDigest: payloadDigest
      )
      let signature = try privateKey.signature(for: catalogPayload)
      let validatedCatalog = try AppleInstallerTrustCore().validateSupportCatalog(
        payload: catalogPayload,
        signature: signature,
        trustRoot: trustRoot,
        now: validationTime,
        expectedChannel: "edge"
      )
      guard case .admitted(let record) = validatedCatalog.admission(for: "apple,j314s"),
        let delivery = record.delivery
      else {
        return XCTFail("Expected admitted catalog record")
      }
      let missingEngineURL = URL(fileURLWithPath: "/nonexistent/never-unpacked-engine.tar.gz")
      let assets = PreparedInstallerAssets(
        catalogIdentity: validatedCatalog.acceptedIdentity,
        installer: record,
        engine: StagedInstallerArtifact(
          artifact: delivery.engine,
          fileURL: missingEngineURL,
          reusedExistingFile: false
        ),
        metadata: StagedInstallerArtifact(
          artifact: delivery.metadata,
          fileURL: URL(fileURLWithPath: "/nonexistent/metadata.json"),
          reusedExistingFile: false
        ),
        payload: StagedInstallerArtifact(
          artifact: delivery.payload,
          fileURL: URL(fileURLWithPath: "/nonexistent/payload.zip"),
          reusedExistingFile: false
        )
      )
      let release = PreparedInstallerRelease(
        assets: assets,
        catalogDocuments: InstallerReleaseCatalogDocuments(
          payload: catalogPayload, signature: signature
        ),
        channel: .edge
      )
      let configuration = InstallerReleaseConfiguration(
        channels: ReleaseChannelEndpoints(endpoints: [
          .stable: URL(string: "https://example.invalid/stable/catalog.signed.json")!,
          .rc: URL(string: "https://example.invalid/rc/catalog.signed.json")!,
          .edge: URL(string: "https://example.invalid/edge/catalog.signed.json")!,
        ])!,
        defaultChannel: .edge,
        trustRoot: trustRoot,
        helperMachServiceName: "com.omarchy.apple.installer.helper",
        helperCodeSigningRequirement: #"identifier "com.omarchy.apple.installer.helper""#
      )
      let host = AppleSiliconHostInspection(
        identity: AppleMacIdentity(
          model: "MacBookPro18,3",
          chip: "Apple M1 Pro",
          deviceIdentifier: "apple,j314s"
        ),
        eligibility: .requiresSignedCatalog,
        macOSVersion: "Version 26.6.2",
        powerSource: .ac,
        fileVaultEnabled: true,
        storage: topology.apfsStorageInspection
      )

      let prepared = try await InstallerPlanPreparationCoordinator().prepareExecution(
        InstallerPlanPreparationRequest(
          host: host,
          release: release,
          configuration: configuration,
          inspectionTranscript: inspected.transcript,
          candidate: recommendation.candidate,
          requestedLengthBytes: recommendation.requestedLengthBytes,
          validationTime: validationTime,
          scratchDirectory: URL(fileURLWithPath: "/private/tmp")
        )
      )
      XCTAssertEqual(prepared.review.plan.deviceIdentifier, "apple,j314s")
      XCTAssertEqual(prepared.review.plan.lengthBytes, recommendation.requestedLengthBytes)
      XCTAssertEqual(prepared.review.plan.candidateKind, "resize")
    }

    // MARK: - Independent Raw-Plist Differential Parity Tests (B1, B4, B7)

    func testIndependentRawPlistDifferentialParityAcrossM1M2M3M4NeoAndRealHardwareFixture() throws {
      struct Scenario {
        let label: String
        let firmware: HostFirmwareProfile
        let metadata: InstallerPayloadMetadata
        let bundle: RawDiskutilBundle
        let expectedStubSize: UInt64
        let expectedKind: String
        let reservedBytes: UInt64
      }

      let edgeMeta = InstallerPayloadMetadata(
        defaultOSName: "Omarchy",
        supportedFirmware: ["13.5", "14.8.3", "26.6.2"],
        partitions: InstallerPayloadMetadata.bundledDefault.partitions
      )
      let macOS26OnlyMeta = InstallerPayloadMetadata(
        defaultOSName: "Omarchy",
        supportedFirmware: ["26.6.2"],
        partitions: InstallerPayloadMetadata.bundledDefault.partitions
      )

      let realAfterMakeSpace = try RawDiskutilBundle.fromFixtureDirectory(
        Self.repoRoot.appendingPathComponent(
          "Tests/OmarchyAppleInstallerTrustCoreTests/Fixtures/m1-pro-2026-09-28/after-make-space"
        )
      )

      let scenarios: [Scenario] = [
        Scenario(
          label: "Real M1 Pro after-make-space hardware fixture",
          firmware: Self.firmware(deviceClass: "j314sap", chipID: 0x6000),
          metadata: edgeMeta,
          bundle: realAfterMakeSpace,
          expectedStubSize: FirmwareCatalog.macOS26StubSizeBytes,
          // Fixture has 40.66 GB free (sized for the old 2.5 GB stub); with a
          // universal 6 GB stub the 43.03 GB floor selects macOS resize instead.
          expectedKind: "resize",
          reservedBytes: 8 * Self.gib
        ),
        Scenario(
          label: "M1 Pro clean resize",
          firmware: Self.firmware(deviceClass: "j314sap", chipID: 0x6000),
          metadata: edgeMeta,
          bundle: try RawDiskutilBundle.cleanDisk(
            diskGB: 512, macOSFreeGB: 250, macOSVersion: "26.6.2"
          ),
          expectedStubSize: FirmwareCatalog.macOS26StubSizeBytes,
          expectedKind: "resize",
          reservedBytes: 10 * Self.gib
        ),
        Scenario(
          label: "M2 Air unaligned free space + resize",
          firmware: Self.firmware(deviceClass: "j413ap", chipID: 0x8112),
          metadata: edgeMeta,
          bundle: try RawDiskutilBundle.freeSpaceDisk(
            diskGB: 512, freeGB: 120, macOSVersion: "26.6.2"
          ),
          expectedStubSize: FirmwareCatalog.macOS26StubSizeBytes,
          expectedKind: "free",
          reservedBytes: 8 * Self.gib
        ),
        Scenario(
          label: "M3 Air 14.8.3 (6 GB universal stub)",
          firmware: Self.firmware(deviceClass: "j613ap", chipID: 0x8122),
          metadata: edgeMeta,
          bundle: try RawDiskutilBundle.cleanDisk(
            diskGB: 512, macOSFreeGB: 200, macOSVersion: "26.6.2"
          ),
          expectedStubSize: FirmwareCatalog.macOS26StubSizeBytes,
          expectedKind: "resize",
          reservedBytes: 8 * Self.gib
        ),
        Scenario(
          label: "M3 Air macOS 26.6.2-only (6 GB stub)",
          firmware: Self.firmware(deviceClass: "j613ap", chipID: 0x8122),
          metadata: macOS26OnlyMeta,
          bundle: try RawDiskutilBundle.cleanDisk(
            diskGB: 512, macOSFreeGB: 200, macOSVersion: "26.6.2"
          ),
          expectedStubSize: FirmwareCatalog.macOS26StubSizeBytes,
          expectedKind: "resize",
          reservedBytes: 8 * Self.gib
        ),
        Scenario(
          label: "M4 Pro (6 GB stub)",
          firmware: Self.firmware(deviceClass: "j616sap", chipID: 0x6040),
          metadata: edgeMeta,
          bundle: try RawDiskutilBundle.cleanDisk(
            diskGB: 1000, macOSFreeGB: 400, macOSVersion: "26.6.2"
          ),
          expectedStubSize: FirmwareCatalog.macOS26StubSizeBytes,
          expectedKind: "resize",
          reservedBytes: 12 * Self.gib
        ),
        Scenario(
          label: "MacBook Neo (6 GB stub, tight disk near floor)",
          firmware: Self.firmware(deviceClass: "j700ap", chipID: 0x8140),
          metadata: edgeMeta,
          bundle: try RawDiskutilBundle.cleanDisk(
            diskGB: 256, macOSFreeGB: 98, macOSVersion: "26.6.2"
          ),
          expectedStubSize: FirmwareCatalog.macOS26StubSizeBytes,
          expectedKind: "resize",
          reservedBytes: 7 * Self.gib
        ),
      ]

      let planner = NativeInstallPlanner()
      for scenario in scenarios {
        let topology = try scenario.bundle.probeTopology(
          macOSVersion: scenario.firmware.macOSVersion
        )
        let inspected = try planner.inspect(
          topology: topology,
          firmware: scenario.firmware,
          metadata: scenario.metadata,
          requireFirmwareEligibility: true
        )
        XCTAssertEqual(inspected.stubSizeBytes, scenario.expectedStubSize, scenario.label)
        let inventory = try XCTUnwrap(inspected.validated.inventory, scenario.label)
        let recommendation = try InstallerAllocationRecommendation(
          inventory: inventory,
          reservedBytes: scenario.reservedBytes
        )
        XCTAssertEqual(recommendation.candidate.kind, scenario.expectedKind, scenario.label)

        let planRequest = try PinnedAsahiPlanRequest(
          inventory: inventory,
          candidate: recommendation.candidate,
          requestedLengthBytes: recommendation.requestedLengthBytes
        )
        let planIdentity = try Self.makePlanIdentity()
        let planningTranscript = try planner.plan(
          inspectionTranscript: inspected.transcript,
          request: planRequest,
          identity: planIdentity,
          deviceIdentifier: inspected.validated.deviceIdentifier
        )
        let plan = try XCTUnwrap(
          try AppleInstallerTrustCore().validateEngineTranscript(planningTranscript).plan,
          scenario.label
        )

        let pythonResult = try runIndependentRawPlistPythonCheck(
          bundle: scenario.bundle,
          firmware: scenario.firmware,
          metadata: scenario.metadata,
          requireFirmwareEligibility: true,
          swiftTranscript: planningTranscript,
          swiftPlan: plan
        )
        XCTAssertEqual(pythonResult.status, "admitted", "\(scenario.label): \(pythonResult.detail)")
        XCTAssertEqual(pythonResult.pythonStubSize, scenario.expectedStubSize, scenario.label)
        XCTAssertEqual(pythonResult.pythonLayoutDigest, inventory.layoutDigest, scenario.label)
        XCTAssertEqual(
          pythonResult.pythonCandidateCount, inventory.candidates.count, scenario.label)
        XCTAssertEqual(pythonResult.admittedPlanDigest, plan.planDigest, scenario.label)
        XCTAssertEqual(pythonResult.admittedOffsetBytes, plan.offsetBytes, scenario.label)
        XCTAssertEqual(pythonResult.admittedLengthBytes, plan.lengthBytes, scenario.label)
      }
    }

    /// Exact B1 counterexample: 512 GB disk with an interrupted 6 GB stub (3 GB free,
    /// missing `SystemVersion.plist`, no `/Library`).
    /// - When mounted, BOTH Swift and Python independently parse the raw plists and emit
    ///   2 resize candidates (`disk0s2` and `disk0s3`) with identical `layout_digest`!
    /// - When unmounted, Swift refuses to guess and fails closed with
    ///   `NativePlanningError.unverifiedUnmountedOSContainer("disk0s3")`.
    func testInterrupted6GBStubCounterexampleMatchesPythonWhenMountedAndFailsClosedWhenUnmounted()
      throws
    {
      let firmware = Self.firmware(deviceClass: "j616sap", chipID: 0x6040)
      let metadata = InstallerPayloadMetadata(
        defaultOSName: "Omarchy",
        supportedFirmware: ["26.6.2"],
        partitions: InstallerPayloadMetadata.bundledDefault.partitions
      )
      let planner = NativeInstallPlanner()

      // 1. Mounted interrupted 6 GB stub (3 GB free, missing SystemVersion.plist, no /Library)
      let mountedBundle = try RawDiskutilBundle.interrupted6GBStubDisk(
        mounted: true,
        hasLibrary: false,
        productVersion: nil,
        macOSVersion: firmware.macOSVersion
      )
      let mountedTopology = try mountedBundle.probeTopology(macOSVersion: firmware.macOSVersion)
      let inspected = try planner.inspect(
        topology: mountedTopology,
        firmware: firmware,
        metadata: metadata,
        requireFirmwareEligibility: true
      )
      let inventory = try XCTUnwrap(inspected.validated.inventory)
      let resizeSources = inventory.candidates.filter { $0.kind == "resize" }.map(
        \.sourceIdentifier)
      XCTAssertEqual(resizeSources, ["disk0s2", "disk0s3"])

      let macOSCandidate = try XCTUnwrap(
        inventory.candidates.first { $0.kind == "resize" && $0.sourceIdentifier == "disk0s2" }
      )
      let rec = try InstallerAllocationRecommendation(inventory: inventory)
      XCTAssertEqual(rec.candidate.sourceIdentifier, macOSCandidate.sourceIdentifier)

      let transcript = try planner.plan(
        inspectionTranscript: inspected.transcript,
        request: try PinnedAsahiPlanRequest(
          inventory: inventory,
          candidate: rec.candidate,
          requestedLengthBytes: rec.requestedLengthBytes
        ),
        identity: try Self.makePlanIdentity(),
        deviceIdentifier: "apple,j616s"
      )
      let plan = try XCTUnwrap(
        try AppleInstallerTrustCore().validateEngineTranscript(transcript).plan
      )

      let pythonResult = try runIndependentRawPlistPythonCheck(
        bundle: mountedBundle,
        firmware: firmware,
        metadata: metadata,
        requireFirmwareEligibility: true,
        swiftTranscript: transcript,
        swiftPlan: plan
      )
      XCTAssertEqual(pythonResult.status, "admitted", pythonResult.detail)
      XCTAssertEqual(pythonResult.pythonLayoutDigest, inventory.layoutDigest)
      XCTAssertEqual(pythonResult.pythonCandidateCount, 2)
      XCTAssertEqual(pythonResult.admittedPlanDigest, plan.planDigest)

      // 2. Same interrupted 6 GB stub when UNMOUNTED -> Swift refuses to guess and fails closed!
      let unmountedBundle = try RawDiskutilBundle.interrupted6GBStubDisk(
        mounted: false,
        hasLibrary: false,
        productVersion: nil,
        macOSVersion: firmware.macOSVersion
      )
      let unmountedTopology = try unmountedBundle.probeTopology(macOSVersion: firmware.macOSVersion)
      XCTAssertThrowsError(
        try planner.inspect(
          topology: unmountedTopology,
          firmware: firmware,
          metadata: metadata,
          requireFirmwareEligibility: true
        )
      ) { error in
        XCTAssertEqual(
          error as? NativePlanningError,
          .unverifiedUnmountedOSContainer(partitionIdentifier: "disk0s3")
        )
      }
    }

    func testIndependentRawPlistDifferentialParityForExistingInstallBareStubAndPartialInstall()
      throws
    {
      let firmware = Self.firmware(deviceClass: "j314sap", chipID: 0x6000)
      let metadata = InstallerPayloadMetadata.bundledDefault
      let planner = NativeInstallPlanner()

      // 1. Existing 4-partition Omarchy install with absorbed leading + trailing free space
      let existingBundle = try RawDiskutilBundle.existingInstallWithAbsorbedFreeSpace(
        macOSVersion: firmware.macOSVersion
      )
      let existingTopology = try existingBundle.probeTopology(macOSVersion: firmware.macOSVersion)
      let existingInspected = try planner.inspect(
        topology: existingTopology, firmware: firmware, metadata: metadata
      )
      let existingInventory = try XCTUnwrap(existingInspected.validated.inventory)
      let replaceCandidate = try XCTUnwrap(
        existingInventory.candidates.first { $0.kind == "replace" }
      )
      let existingTranscript = try planner.plan(
        inspectionTranscript: existingInspected.transcript,
        request: try PinnedAsahiPlanRequest(
          inventory: existingInventory,
          candidate: replaceCandidate,
          requestedLengthBytes: replaceCandidate.lengthBytes
        ),
        identity: try Self.makePlanIdentity(),
        deviceIdentifier: "apple,j314s"
      )
      let existingPlan = try XCTUnwrap(
        try AppleInstallerTrustCore().validateEngineTranscript(existingTranscript).plan
      )
      let existingPy = try runIndependentRawPlistPythonCheck(
        bundle: existingBundle,
        firmware: firmware,
        metadata: metadata,
        requireFirmwareEligibility: false,
        swiftTranscript: existingTranscript,
        swiftPlan: existingPlan
      )
      XCTAssertEqual(existingPy.status, "admitted", existingPy.detail)
      XCTAssertEqual(existingPy.pythonLayoutDigest, existingInventory.layoutDigest)
      XCTAssertEqual(existingPy.admittedPlanDigest, existingPlan.planDigest)
      XCTAssertEqual(
        existingPy.admittedCandidateIdentityDigest,
        replaceCandidate.identityDigest
      )

      // 2. Bare stub (no VG, single unnamed-role volume "Omarchy")
      let bareBundle = try RawDiskutilBundle.bareStubDisk(macOSVersion: firmware.macOSVersion)
      let bareTopology = try bareBundle.probeTopology(macOSVersion: firmware.macOSVersion)
      let bareInspected = try planner.inspect(
        topology: bareTopology, firmware: firmware, metadata: metadata
      )
      guard case .bareStub(let stubPart, let volName) = bareInspected.recognition else {
        return XCTFail("Expected .bareStub recognition")
      }
      XCTAssertEqual(stubPart.identifier, "disk0s3")
      XCTAssertEqual(volName, "Omarchy")
      let bareInventory = try XCTUnwrap(bareInspected.validated.inventory)
      XCTAssertFalse(bareInventory.candidates.contains { $0.kind == "replace" })
      let bareRec = try InstallerAllocationRecommendation(inventory: bareInventory)
      let bareTranscript = try planner.plan(
        inspectionTranscript: bareInspected.transcript,
        request: try PinnedAsahiPlanRequest(
          inventory: bareInventory,
          candidate: bareRec.candidate,
          requestedLengthBytes: bareRec.requestedLengthBytes
        ),
        identity: try Self.makePlanIdentity(),
        deviceIdentifier: "apple,j314s"
      )
      let barePlan = try XCTUnwrap(
        try AppleInstallerTrustCore().validateEngineTranscript(bareTranscript).plan
      )
      let barePy = try runIndependentRawPlistPythonCheck(
        bundle: bareBundle,
        firmware: firmware,
        metadata: metadata,
        requireFirmwareEligibility: false,
        swiftTranscript: bareTranscript,
        swiftPlan: barePlan
      )
      XCTAssertEqual(barePy.status, "admitted", barePy.detail)
      XCTAssertEqual(barePy.pythonLayoutDigest, bareInventory.layoutDigest)

      // 3. Partial install (mounted stub + EFI - OMARC + boot, missing root)
      let partialBundle = try RawDiskutilBundle.partialInstallDisk(
        macOSVersion: firmware.macOSVersion
      )
      let partialTopology = try partialBundle.probeTopology(macOSVersion: firmware.macOSVersion)
      let partialInspected = try planner.inspect(
        topology: partialTopology, firmware: firmware, metadata: metadata
      )
      guard case .partialInstall(let partialParts) = partialInspected.recognition else {
        return XCTFail("Expected .partialInstall recognition")
      }
      XCTAssertEqual(partialParts.map(\.identifier), ["disk0s3", "disk0s4", "disk0s5"])
      let partialInventory = try XCTUnwrap(partialInspected.validated.inventory)
      let partialRec = try InstallerAllocationRecommendation(inventory: partialInventory)
      let partialTranscript = try planner.plan(
        inspectionTranscript: partialInspected.transcript,
        request: try PinnedAsahiPlanRequest(
          inventory: partialInventory,
          candidate: partialRec.candidate,
          requestedLengthBytes: partialRec.requestedLengthBytes
        ),
        identity: try Self.makePlanIdentity(),
        deviceIdentifier: "apple,j314s"
      )
      let partialPlan = try XCTUnwrap(
        try AppleInstallerTrustCore().validateEngineTranscript(partialTranscript).plan
      )
      let partialPy = try runIndependentRawPlistPythonCheck(
        bundle: partialBundle,
        firmware: firmware,
        metadata: metadata,
        requireFirmwareEligibility: false,
        swiftTranscript: partialTranscript,
        swiftPlan: partialPlan
      )
      XCTAssertEqual(partialPy.status, "admitted", partialPy.detail)
      XCTAssertEqual(partialPy.pythonLayoutDigest, partialInventory.layoutDigest)
    }

    func testIndependentRawPlistPythonRefusalParityForTrappedUnsupportedExhaustedFirmwareAndDrift()
      throws
    {
      let planner = NativeInstallPlanner()
      let firmware = Self.firmware(deviceClass: "j314sap", chipID: 0x6000)
      let edgeMeta = InstallerPayloadMetadata(
        defaultOSName: "Omarchy",
        supportedFirmware: ["13.5", "14.8.3", "26.6.2"],
        partitions: InstallerPayloadMetadata.bundledDefault.partitions
      )

      // 1. Trapped container (real captured hardware fixture!) -> refused by BOTH Swift & Python!
      let realTrapped = try RawDiskutilBundle.fromFixtureDirectory(
        Self.repoRoot.appendingPathComponent(
          "Tests/OmarchyAppleInstallerTrustCoreTests/Fixtures/trapped-space-apfs-shrink/after-stall"
        )
      )
      let trappedTopology = try realTrapped.probeTopology(macOSVersion: firmware.macOSVersion)
      XCTAssertThrowsError(
        try planner.inspect(topology: trappedTopology, firmware: firmware, metadata: edgeMeta)
      ) { error in
        guard case NativePlanningError.trappedMacOSContainer = error else {
          return XCTFail("Expected trappedMacOSContainer, got \(error)")
        }
      }
      let trappedPy = try runIndependentRawPlistPythonCheck(
        bundle: realTrapped,
        firmware: firmware,
        metadata: edgeMeta,
        requireFirmwareEligibility: true,
        swiftTranscript: nil,
        swiftPlan: nil
      )
      XCTAssertEqual(trappedPy.status, "planning_rejected", trappedPy.detail)
      XCTAssertTrue(
        trappedPy.detail.contains("inconsistent macOS resize metrics"),
        "Unexpected trapped Python refusal: \(trappedPy.detail)"
      )

      // 2. Unsupported board (`j999zap`) -> refused by BOTH Swift & Python!
      let unsupportedFW = Self.firmware(deviceClass: "j999zap", chipID: 0x9999)
      let unsupportedSwift = try planner.inspect(
        topology: nil, firmware: unsupportedFW, metadata: edgeMeta
      )
      XCTAssertEqual(unsupportedSwift.validated.support, .unsupported)
      XCTAssertNil(unsupportedSwift.validated.inventory)
      let unsupportedPy = try runIndependentRawPlistPythonCheck(
        bundle: try RawDiskutilBundle.cleanDisk(
          diskGB: 512, macOSFreeGB: 200, macOSVersion: unsupportedFW.macOSVersion
        ),
        firmware: unsupportedFW,
        metadata: edgeMeta,
        requireFirmwareEligibility: true,
        swiftTranscript: nil,
        swiftPlan: nil
      )
      XCTAssertEqual(unsupportedPy.status, "unsupported", unsupportedPy.detail)

      // 3. Exhausted container (10 GB free < 38 GB reserve):
      //    BOTH Swift and Python produce identical `layout_digest` with
      //    `minimum_container_bytes > length_bytes`, AND BOTH refuse planning/admission!
      let exhaustedBundle = try RawDiskutilBundle.cleanDisk(
        diskGB: 256, macOSFreeGB: 10, macOSVersion: firmware.macOSVersion
      )
      let exhaustedTopology = try exhaustedBundle.probeTopology(macOSVersion: firmware.macOSVersion)
      let exhaustedInspected = try planner.inspect(
        topology: exhaustedTopology, firmware: firmware, metadata: edgeMeta
      )
      let exhaustedInventory = try XCTUnwrap(exhaustedInspected.validated.inventory)
      let exhaustedCandidate = try XCTUnwrap(exhaustedInventory.candidates.first)
      XCTAssertGreaterThan(exhaustedCandidate.minimumContainerBytes, exhaustedCandidate.lengthBytes)
      XCTAssertThrowsError(
        try InstallerAllocationRecommendation(inventory: exhaustedInventory)
      )
      // Construct a canonically formatted plan with a real bare 64-hex `plan_digest` so
      // `omarchy_execution.admit_execution` passes request/identity/binding/layout validation and
      // reaches `_select_candidate`, rejecting with the real capacity reason (`approved extent changed`).
      let exhaustedOffset =
        exhaustedCandidate.offsetBytes + exhaustedCandidate.lengthBytes
        - exhaustedCandidate.minimumInstallBytes
      let provisionalExhaustedPlan = EnginePlanMessage(
        planDigest: "",
        deviceIdentifier: "apple,j314s",
        storeIdentifier: exhaustedInventory.systemStoreIdentifier,
        layoutDigest: exhaustedInventory.layoutDigest,
        candidateKind: exhaustedCandidate.kind,
        sourceIdentifier: exhaustedCandidate.sourceIdentifier,
        offsetBytes: exhaustedOffset,
        lengthBytes: exhaustedCandidate.minimumInstallBytes,
        engineVersion: "v0.9.2-omarchy.20261216.12a0cadddbbd",
        engineDigest: "sha256:" + String(repeating: "d", count: 64),
        metadataDigest: "sha256:" + String(repeating: "e", count: 64),
        payloadDigest: "sha256:" + String(repeating: "f", count: 64),
        repairManifestDigest: nil,
        requiredHumanSteps: NativeInstallPlanner.requiredHumanSteps
      )
      let canonicalExhaustedPlan = ValidatedEnginePlan(
        planDigest: provisionalExhaustedPlan.computedPlanDigest,
        deviceIdentifier: provisionalExhaustedPlan.deviceIdentifier,
        storeIdentifier: provisionalExhaustedPlan.storeIdentifier,
        layoutDigest: provisionalExhaustedPlan.layoutDigest,
        candidateKind: provisionalExhaustedPlan.candidateKind,
        sourceIdentifier: provisionalExhaustedPlan.sourceIdentifier,
        offsetBytes: provisionalExhaustedPlan.offsetBytes,
        lengthBytes: provisionalExhaustedPlan.lengthBytes,
        engineVersion: provisionalExhaustedPlan.engineVersion,
        engineDigest: provisionalExhaustedPlan.engineDigest,
        metadataDigest: provisionalExhaustedPlan.metadataDigest,
        payloadDigest: provisionalExhaustedPlan.payloadDigest,
        repairManifestDigest: nil,
        requiredHumanSteps: provisionalExhaustedPlan.requiredHumanSteps
      )
      let exhaustedPy = try runIndependentRawPlistPythonCheck(
        bundle: exhaustedBundle,
        firmware: firmware,
        metadata: edgeMeta,
        requireFirmwareEligibility: true,
        swiftTranscript: nil,
        swiftPlan: canonicalExhaustedPlan
      )
      XCTAssertEqual(exhaustedPy.status, "admission_rejected", exhaustedPy.detail)
      XCTAssertEqual(exhaustedPy.detail, "approved extent changed")
      XCTAssertEqual(exhaustedPy.pythonLayoutDigest, exhaustedInventory.layoutDigest)

      // 4. Stale system firmware (Neo on 26.6 trying edge 26.6.2) -> refused by BOTH Swift & Python!
      let oldNeo = HostFirmwareProfile(
        deviceClass: "j700ap",
        chipID: 0x8140,
        systemFirmwareVersion: "mBoot-18000.161.9",
        macOSVersion: "26.6",
        sfrRestoreVersion: "25.7.72.0.0,0"
      )
      let neoBundle = try RawDiskutilBundle.cleanDisk(
        diskGB: 256, macOSFreeGB: 120, macOSVersion: "26.6"
      )
      let neoTopology = try neoBundle.probeTopology(macOSVersion: "26.6")
      // Welcome (`requireFirmwareEligibility: false`) succeeds; `preparePlan` (`true`) refuses!
      XCTAssertNoThrow(
        try planner.inspect(
          topology: neoTopology,
          firmware: oldNeo,
          metadata: edgeMeta,
          requireFirmwareEligibility: false
        )
      )
      XCTAssertThrowsError(
        try planner.inspect(
          topology: neoTopology,
          firmware: oldNeo,
          metadata: edgeMeta,
          requireFirmwareEligibility: true
        )
      ) { error in
        XCTAssertEqual(
          error as? FirmwareEligibilityError,
          .systemFirmwareOlderThanMacOS("26.6.2")
        )
      }
      let oldNeoPy = try runIndependentRawPlistPythonCheck(
        bundle: neoBundle,
        firmware: oldNeo,
        metadata: edgeMeta,
        requireFirmwareEligibility: true,
        swiftTranscript: nil,
        swiftPlan: nil
      )
      XCTAssertEqual(oldNeoPy.status, "firmware_rejected", oldNeoPy.detail)
      XCTAssertTrue(
        oldNeoPy.detail.contains("system firmware is older than macOS 26.6.2"),
        "Unexpected firmware refusal: \(oldNeoPy.detail)"
      )

      // 5. Image device-class disqualification (`excluded_device_classes`) -> refused by BOTH!
      let disqualifiedMeta = InstallerPayloadMetadata(
        defaultOSName: "Omarchy",
        supportedFirmware: ["13.5", "14.8.3", "26.6.2"],
        partitions: InstallerPayloadMetadata.bundledDefault.partitions,
        allowedDeviceClasses: nil,
        excludedDeviceClasses: ["j314sap"]
      )
      let cleanBundle = try RawDiskutilBundle.cleanDisk(
        diskGB: 512, macOSFreeGB: 200, macOSVersion: firmware.macOSVersion
      )
      let cleanTopology = try cleanBundle.probeTopology(macOSVersion: firmware.macOSVersion)
      XCTAssertThrowsError(
        try planner.inspect(
          topology: cleanTopology,
          firmware: firmware,
          metadata: disqualifiedMeta,
          requireFirmwareEligibility: true
        )
      ) { error in
        XCTAssertEqual(
          error as? NativePlanningError,
          .imageNotQualifiedForDevice("j314sap")
        )
      }
      let disqualifiedPy = try runIndependentRawPlistPythonCheck(
        bundle: cleanBundle,
        firmware: firmware,
        metadata: disqualifiedMeta,
        requireFirmwareEligibility: true,
        swiftTranscript: nil,
        swiftPlan: nil
      )
      XCTAssertEqual(disqualifiedPy.status, "image_disqualified", disqualifiedPy.detail)
      XCTAssertTrue(
        disqualifiedPy.detail.contains("this image is not qualified for this Mac"),
        "Unexpected disqualification detail: \(disqualifiedPy.detail)"
      )

      // 6. Live space drift between Swift planning and Python admission -> rejected by Python!
      let cleanInspected = try planner.inspect(
        topology: cleanTopology, firmware: firmware, metadata: edgeMeta
      )
      let cleanInventory = try XCTUnwrap(cleanInspected.validated.inventory)
      let cleanRec = try InstallerAllocationRecommendation(inventory: cleanInventory)
      let cleanTranscript = try planner.plan(
        inspectionTranscript: cleanInspected.transcript,
        request: try PinnedAsahiPlanRequest(
          inventory: cleanInventory,
          candidate: cleanRec.candidate,
          requestedLengthBytes: cleanRec.maximumBytes
        ),
        identity: try Self.makePlanIdentity(),
        deviceIdentifier: "apple,j314s"
      )
      let cleanPlan = try XCTUnwrap(
        try AppleInstallerTrustCore().validateEngineTranscript(cleanTranscript).plan
      )
      let shrunkBundle = try RawDiskutilBundle.cleanDisk(
        diskGB: 512, macOSFreeGB: 50, macOSVersion: firmware.macOSVersion
      )
      let driftedPy = try runIndependentRawPlistPythonCheck(
        bundle: shrunkBundle,
        firmware: firmware,
        metadata: edgeMeta,
        requireFirmwareEligibility: true,
        swiftTranscript: cleanTranscript,
        swiftPlan: cleanPlan
      )
      XCTAssertEqual(driftedPy.status, "admission_rejected", driftedPy.detail)
      XCTAssertTrue(
        driftedPy.detail.contains("approved extent changed"),
        "Unexpected drift rejection: \(driftedPy.detail)"
      )
    }

    // MARK: - Independent Raw-Plist Python Differential Harness

    private struct PythonDifferentialResult: Decodable {
      let status: String
      let detail: String
      let usedRealUpstreamModules: Bool?
      let pythonStubSize: UInt64?
      let pythonLayoutDigest: String?
      let pythonCandidateCount: Int?
      let admittedPlanDigest: String?
      let admittedOffsetBytes: UInt64?
      let admittedLengthBytes: UInt64?
      let admittedCandidateIdentityDigest: String?
    }

    /// Resolves and SHA-256-verifies the locked `.28` engine base tarball from
    /// `Engine/source-lock.json` (`~/.cache/omarchy-engine/<base_sha256>` or
    /// `OMARCHY_ENGINE_BASE_TARBALL`) so differential parity tests execute the
    /// REAL locked `.28` `diskutil.py`, `osenum.py`, `osinstall.py`, `util.py`,
    /// and `main.py` modules rather than hand-rolled stand-ins.
    private static func resolveLockedEngineBaseTarball() throws -> (path: String, sha256: String) {
      let lockURL = Self.repoRoot.appendingPathComponent("Engine/source-lock.json")
      let lockData = try Data(contentsOf: lockURL)
      guard
        let lockJSON = try JSONSerialization.jsonObject(with: lockData) as? [String: Any],
        let incremental = lockJSON["incremental_build"] as? [String: Any],
        let expectedSHA = incremental["base_sha256"] as? String,
        expectedSHA.count == 64
      else {
        throw XCTSkip("Engine/source-lock.json missing incremental_build.base_sha256")
      }
      var candidates = [String]()
      if let envOverride = ProcessInfo.processInfo.environment["OMARCHY_ENGINE_BASE_TARBALL"],
        !envOverride.isEmpty
      {
        candidates.append(envOverride)
      }
      let homeCache = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent(".cache/omarchy-engine/\(expectedSHA)").path
      candidates.append(homeCache)
      for path in candidates where FileManager.default.isReadableFile(atPath: path) {
        let data = try Data(contentsOf: URL(fileURLWithPath: path))
        let actual = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        if actual == expectedSHA {
          return (path, expectedSHA)
        }
      }
      throw XCTSkip(
        "Locked .28 engine tarball (\(expectedSHA)) not cached at \(homeCache); skipping real-upstream differential parity check"
      )
    }

    /// Passes ONLY raw base64-encoded `diskutil` plists, mounted-volume filesystem
    /// facts, firmware profile, and metadata JSON to Python, executing the REAL
    /// locked `.28` `diskutil.DiskUtil`, `osenum.OSEnum`, `osinstall.OSInstaller`,
    /// `util`, and `main.InstallerMain` alongside repo `Engine/overlay/src`
    /// (`omarchy_firmware`, `omarchy_planner`, `omarchy_contract`, `omarchy_execution`).
    private func runIndependentRawPlistPythonCheck(
      bundle: RawDiskutilBundle,
      firmware: HostFirmwareProfile,
      metadata: InstallerPayloadMetadata,
      requireFirmwareEligibility: Bool,
      swiftTranscript: Data?,
      swiftPlan: ValidatedEnginePlan?
    ) throws -> PythonDifferentialResult {
      let lockedTarball = try Self.resolveLockedEngineBaseTarball()
      let overlaySrc = Self.repoRoot.appendingPathComponent("Engine/overlay/src").path
      let bindingDigest = "sha256:" + String(repeating: "1", count: 64)
      let trustRootFingerprint = "sha256:" + String(repeating: "2", count: 64)
      let catalogPayloadDigest = "sha256:" + String(repeating: "3", count: 64)

      var templateObject: [String: Any] = [
        "omarchy_target": "apple-silicon-full-os",
        "default_os_name": metadata.defaultOSName,
        "partitions": metadata.partitions.map {
          [
            "name": $0.name,
            "type": $0.type,
            "size": "\($0.sizeBytes)B",
            "expand": $0.expand,
          ]
        },
      ]
      if let fw = metadata.supportedFirmware {
        templateObject["supported_fw"] = fw
      }
      if let allowed = metadata.allowedDeviceClasses {
        templateObject["allowed_device_classes"] = allowed
      }
      if !metadata.excludedDeviceClasses.isEmpty {
        templateObject["excluded_device_classes"] = metadata.excludedDeviceClasses
      }

      var inputObject: [String: Any] = [
        "overlay_src": overlaySrc,
        "base_tarball": lockedTarball.path,
        "patch_path": Self.repoRoot.appendingPathComponent(
          "Engine/patches/0001-omarchy-engine-runtime.patch"
        ).path,
        "require_firmware_eligibility": requireFirmwareEligibility,
        "firmware": [
          "device_class": firmware.deviceClass,
          "chip_id": firmware.chipID,
          "sys_firmware": firmware.systemFirmwareVersion,
          "macos_ver": firmware.macOSVersion,
          "sfr_full_ver": firmware.sfrRestoreVersion as Any,
        ],
        "metadata": ["os_list": [templateObject]],
        "raw_plists": bundle.jsonPayload(),
      ]
      if let swiftTranscript {
        inputObject["swift_transcript"] = String(decoding: swiftTranscript, as: UTF8.self)
      }
      if let swiftPlan {
        inputObject["request"] = [
          "format": 1,
          "operation": swiftPlan.candidateKind == "repair"
            ? "repair-installed-system" : "install",
          "plan_digest": swiftPlan.planDigest,
          "device_identifier": swiftPlan.deviceIdentifier,
          "store_identifier": swiftPlan.storeIdentifier,
          "layout_digest": swiftPlan.layoutDigest,
          "candidate_kind": swiftPlan.candidateKind,
          "source_identifier": swiftPlan.sourceIdentifier,
          "offset_bytes": swiftPlan.offsetBytes,
          "length_bytes": swiftPlan.lengthBytes,
          "engine_version": swiftPlan.engineVersion,
          "required_human_steps": swiftPlan.requiredHumanSteps,
        ]
        inputObject["identity"] = [
          "format": 1,
          "binding_digest": bindingDigest,
          "trust_root_fingerprint": trustRootFingerprint,
          "catalog_sequence": 42,
          "catalog_payload_digest": catalogPayloadDigest,
          "plan_digest": swiftPlan.planDigest,
          "engine_digest": swiftPlan.engineDigest,
          "metadata_digest": swiftPlan.metadataDigest,
          "payload_digest": swiftPlan.payloadDigest,
        ]
      }

      let script = """
        import base64, json, os, plistlib, re, subprocess, sys, tarfile, tempfile
        from pathlib import Path
        from types import SimpleNamespace

        payload = json.loads(sys.stdin.read())

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream_dir = root / "upstream"
            upstream_dir.mkdir()
            wanted = {
                "bugs.py", "diskutil.py", "m1n1.py", "main.py", "osenum.py",
                "osinstall.py", "reporting.py", "stub.py", "system.py",
                "urlcache.py", "util.py",
            }
            with tarfile.open(payload["base_tarball"], "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    rel = member.name.lstrip("./")
                    base = os.path.basename(rel)
                    if base.startswith("._"):
                        continue
                    if ("/" not in rel and base in wanted) or (
                        rel.startswith("asahi_firmware/") and rel.endswith(".py")
                    ):
                        dest = upstream_dir / rel
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        dest.write_bytes(tf.extractfile(member).read())

            # Put repo Engine/overlay/src FIRST, then locked .28 upstream modules.
            sys.path.insert(0, str(upstream_dir))
            sys.path.insert(0, payload["overlay_src"])

            import diskutil, main as upstream_main, osenum, osinstall, util
            import omarchy_contract, omarchy_execution, omarchy_firmware, omarchy_planner

            # Apply any newer patched CHIP_MIN_VER / DEVICES / IPSW_VERSIONS additions from the
            # current repo's 0001-omarchy-engine-runtime.patch on top of locked .28 main.py.
            patch_text = Path(payload["patch_path"]).read_text()
            main_patch = patch_text.split("diff --git a/src/main.py")[1].split("diff --git")[0]
            chip_min_ver = dict(upstream_main.CHIP_MIN_VER)
            for c, v in re.findall(r'^\\+    (0x[0-9a-f]{4}): "([0-9.]+)",', main_patch, re.M):
                chip_min_ver[int(c, 16)] = v
            devices = dict(upstream_main.DEVICES)
            for b, v in re.findall(r'^\\+    "([jk][0-9]+[a-z]*ap)": +Device\\("([0-9.]+)", False\\),', main_patch, re.M):
                devices[b] = upstream_main.Device(v, False)
            added_ipsw_lines = []
            for line in main_patch.splitlines():
                if line.startswith("+    IPSW(") or (added_ipsw_lines and not added_ipsw_lines[-1].endswith("),")):
                    if line.startswith("+"):
                        added_ipsw_lines.append(line[1:].strip())
            patched_ipsws = eval("[" + " ".join(added_ipsw_lines) + "]", {"IPSW": upstream_main.IPSW})
            patched_versions = {ipsw.version for ipsw in patched_ipsws}
            ipsw_versions = patched_ipsws + [
                ipsw for ipsw in upstream_main.IPSW_VERSIONS if ipsw.version not in patched_versions
            ]

            fw = payload["firmware"]
            raw = payload["raw_plists"]
            def load_b64_plist(s):
                return plistlib.loads(base64.b64decode(s))

            root_info = load_b64_plist(raw["root_info"])
            list_plist = load_b64_plist(raw["internal_physical_list"])
            apfs_list = load_b64_plist(raw["apfs_list"])
            vg_plist = load_b64_plist(raw["apfs_volumegroups"])
            disk_infos = {k: load_b64_plist(v) for k, v in raw["disk_info"].items()}
            part_infos = {k: load_b64_plist(v) for k, v in raw["partition_info"].items()}
            limits_by_key = {k: load_b64_plist(v) for k, v in raw["resize_limits"].items()}
            mounted_volumes = raw["mounted_volumes"]

            boot_vgid = root_info["APFSVolumeGroupID"]
            sysinfo = SimpleNamespace(
                device_class=fw["device_class"],
                chip_id=fw["chip_id"],
                sys_firmware=fw["sys_firmware"],
                macos_ver=fw["macos_ver"],
                sfr_full_ver=fw["sfr_full_ver"],
                sfr_ver=fw["sfr_full_ver"],
                fsfr_ver=None,
                boot_uuid=boot_vgid,
                boot_mode="macOS",
            )
            chip_min = chip_min_ver.get(sysinfo.chip_id)
            device = devices.get(sysinfo.device_class)
            if not chip_min or not device or device.expert_only:
                print(json.dumps({
                    "status": "unsupported",
                    "detail": "unsupported device",
                    "usedRealUpstreamModules": True,
                }))
                raise SystemExit(0)

            template = payload["metadata"]["os_list"][0]
            if payload["require_firmware_eligibility"]:
                board = sysinfo.device_class
                allowed = template.get("allowed_device_classes")
                excluded = template.get("excluded_device_classes", [])
                if (allowed is not None and board not in allowed) or board in excluded:
                    print(json.dumps({
                        "status": "image_disqualified",
                        "detail": "this image is not qualified for this Mac",
                        "usedRealUpstreamModules": True,
                    }))
                    raise SystemExit(0)
                try:
                    minver, avail = omarchy_firmware.available_ipsws(
                        ipsw_versions, chip_min_ver, sysinfo, device,
                        template.get("supported_fw"), False, util.split_ver
                    )
                    omarchy_firmware.require_available(minver, avail, util.split_ver)
                except omarchy_firmware.FirmwareRequirementError as err:
                    print(json.dumps({
                        "status": "firmware_rejected",
                        "detail": str(err),
                        "usedRealUpstreamModules": True,
                    }))
                    raise SystemExit(0)

            m_stub26 = re.search(r'^\\+STUB_SIZE_MACOS26 = (.+)$', main_patch, re.M)
            assert m_stub26 is not None, "STUB_SIZE_MACOS26 missing from runtime patch"
            stub_size_macos26 = eval(
                m_stub26.group(1),
                {"align_down": util.align_down, "psize": util.psize, "PART_ALIGN": upstream_main.PART_ALIGN},
            )
            stub_sz = omarchy_firmware.stub_size(
                ipsw_versions, chip_min_ver, sysinfo, device, payload["metadata"], util.split_ver,
                default_size=upstream_main.STUB_SIZE,
                macos26_size=stub_size_macos26,
            )

            # Build real temporary mountpoint directories so REAL `.28/osenum.py` reads
            # `/Library` and `System/Library/CoreServices/SystemVersion.plist` from disk!
            mounts_root = root / "mounts"
            mounts_root.mkdir()
            vg_by_ct = {}
            booted_vg = root_info.get("APFSVolumeGroupID")
            booted_sys_ids = set()
            for c in vg_plist.get("Containers", []):
                vg_by_ct[c.get("ContainerReference")] = c
                vg_by_ct[c.get("APFSContainerUUID")] = c
                for vg in c.get("VolumeGroups", []):
                    if booted_vg and vg.get("APFSVolumeGroupUUID") == booted_vg:
                        for v in vg.get("Volumes", []):
                            if v.get("Role") == "System" and v.get("DeviceIdentifier"):
                                booted_sys_ids.add(v["DeviceIdentifier"])

            vol_to_mount_dir = {}
            for ct in apfs_list.get("Containers", []):
                for vol in ct.get("Volumes", []):
                    dev_id = vol["DeviceIdentifier"]
                    mdir = mounts_root / dev_id
                    mdir.mkdir(parents=True, exist_ok=True)
                    roles = vol.get("Roles", [])
                    if "System" in roles:
                        mp = vol.get("MountPoint")
                        is_booted_vol = (
                            mp == "/"
                            or dev_id in booted_sys_ids
                            or any(s.get("MountPoint") == "/" for s in vol.get("Snapshots", []))
                        )
                        if is_booted_vol:
                            (mdir / "Library").mkdir(exist_ok=True)
                            cs = mdir / "System/Library/CoreServices"
                            cs.mkdir(parents=True, exist_ok=True)
                            (cs / "SystemVersion.plist").write_bytes(
                                plistlib.dumps({"ProductVersion": fw["macos_ver"]})
                            )
                        else:
                            fs = mounted_volumes.get(mp) if mp else None
                            if fs is None:
                                raise RuntimeError(f"Unmounted non-booted OS volume {dev_id} has no mock fs")
                            if fs["hasLibrary"]:
                                (mdir / "Library").mkdir(exist_ok=True)
                            if fs.get("productVersion"):
                                cs = mdir / "System/Library/CoreServices"
                                cs.mkdir(parents=True, exist_ok=True)
                                (cs / "SystemVersion.plist").write_bytes(
                                    plistlib.dumps({"ProductVersion": fs["productVersion"]})
                                )
                    vol_to_mount_dir[dev_id] = str(mdir)

            # Build full `diskutil list -plist` document (physical disk + virtual APFS containers).
            full_list = dict(list_plist)
            full_list.setdefault("WholeDisks", [d["DeviceIdentifier"] for d in full_list["AllDisksAndPartitions"]])
            all_daps = list(full_list["AllDisksAndPartitions"])
            existing_ids = {d["DeviceIdentifier"] for d in all_daps}
            for ct in apfs_list.get("Containers", []):
                cref = ct["ContainerReference"]
                if cref not in existing_ids:
                    all_daps.append({"DeviceIdentifier": cref, "APFSVolumes": ct.get("Volumes", [])})
            full_list["AllDisksAndPartitions"] = all_daps

            class MockDiskUtil(diskutil.DiskUtil):
                def get(self, *args):
                    if args == ("list", "-plist"):
                        return full_list
                    if args == ("apfs", "list", "-plist"):
                        return apfs_list
                    if len(args) == 4 and args[0] == "apfs" and args[1] == "listVolumeGroups" and args[3] == "-plist":
                        c = vg_by_ct.get(args[2]) or {"ContainerReference": args[2], "VolumeGroups": []}
                        return {"Containers": [c]}
                    if len(args) == 3 and args[0] == "info" and args[1] == "-plist":
                        target = args[2]
                        if target in disk_infos:
                            return disk_infos[target]
                        if target in part_infos:
                            return part_infos[target]
                        raise KeyError(f"Unexpected diskutil info target: {target}")
                    if len(args) == 5 and args[0] == "apfs" and args[1] == "resizeContainer" and args[3] == "limits" and args[4] == "-plist":
                        return limits_by_key[args[2]]
                    raise KeyError(f"Unexpected diskutil get: {args}")
                def mount(self, target):
                    return vol_to_mount_dir[target]

            class MockOSEnum(osenum.OSEnum):
                def bputil(self, *args):
                    raise subprocess.CalledProcessError(1, ["bputil"] + list(args))

            # Execute REAL `.28/diskutil.DiskUtil` + REAL `.28/osenum.OSEnum`!
            dutil = MockDiskUtil()
            dutil.get_info()
            sys_disk = dutil.find_system_disk()
            parts = dutil.get_partitions(sys_disk)
            osinfo = MockOSEnum(sysinfo, dutil, sys_disk)
            osinfo.collect(parts)

            # Execute REAL `.28/main.InstallerMain` methods (`get_min_free_space`, `can_resize`,
            # `get_resize_bounds`) + REAL `omarchy_planner.collect_inventory`!
            installer = upstream_main.InstallerMain.__new__(upstream_main.InstallerMain)
            installer.sysinfo = sysinfo
            installer.dutil = dutil
            installer.osinfo = osinfo
            installer.sys_disk = sys_disk
            installer.cur_disk = sys_disk
            installer.parts = parts
            installer.data = payload["metadata"]
            installer.expert = False
            installer.is_edu_128gb = dutil.get_disk_size(sys_disk) < 150 * 1024 * 1024 * 1024

            is_gpt = dutil.disks[sys_disk]["Content"] == "GUID_partition_scheme"
            free_parts = [p for p in parts if p.free and p.size >= upstream_main.STUB_SIZE]
            resizable_parts = [p for p in parts if installer.can_resize(p)]
            # Mirror `omarchy_runtime.py:182-190`: also keep tight non-stub OS containers for shortfalls.
            inventory_resizable = [
                p for p in parts
                if p in resizable_parts or (
                    p.type == "Apple_APFS"
                    and p.container is not None
                    and p.os
                    and any(o.version and not o.stub for o in p.os)
                )
            ]

            try:
                collected = omarchy_planner.collect_inventory(
                    installer,
                    free_parts if is_gpt else [],
                    inventory_resizable if is_gpt else [],
                    stub_sz,
                    upstream_main.PART_ALIGN,
                )
            except omarchy_planner.PlanningError as err:
                print(json.dumps({
                    "status": "planning_rejected",
                    "detail": str(err),
                    "usedRealUpstreamModules": True,
                    "pythonStubSize": stub_sz,
                }))
                raise SystemExit(0)

            live = omarchy_contract.normalized_inventory(
                collected["system_store_identifier"], collected["candidates"]
            )

            if payload.get("swift_transcript"):
                journal_path = root / "swift.jsonl"
                journal_path.write_text(payload["swift_transcript"], encoding="utf-8")
                journal_path.chmod(0o600)
                resumed = omarchy_contract.Journal(str(journal_path))
                assert resumed.sequence == 3

            if not payload.get("request"):
                print(json.dumps({
                    "status": "inspected",
                    "detail": "ok",
                    "usedRealUpstreamModules": True,
                    "pythonStubSize": stub_sz,
                    "pythonLayoutDigest": live["layout_digest"],
                    "pythonCandidateCount": len(live["candidates"]),
                }))
                raise SystemExit(0)

            req_path = root / "request.json"
            id_path = root / "identity.json"
            for p, obj in ((req_path, payload["request"]), (id_path, payload["identity"])):
                p.write_text(json.dumps(obj, separators=(",", ":"), sort_keys=True), encoding="utf-8")
                p.chmod(0o400)
            try:
                admitted = omarchy_execution.admit_execution(
                    request_path=str(req_path),
                    identity_path=str(id_path),
                    live_inventory=live,
                    expected_binding_digest=payload["identity"]["binding_digest"],
                    expected_plan_digest=payload["request"]["plan_digest"],
                )
                print(json.dumps({
                    "status": "admitted",
                    "detail": "ok",
                    "usedRealUpstreamModules": True,
                    "pythonStubSize": stub_sz,
                    "pythonLayoutDigest": live["layout_digest"],
                    "pythonCandidateCount": len(live["candidates"]),
                    "admittedPlanDigest": admitted.plan_digest,
                    "admittedOffsetBytes": admitted.offset_bytes,
                    "admittedLengthBytes": admitted.length_bytes,
                    "admittedCandidateIdentityDigest": admitted.candidate_identity_digest,
                }))
            except omarchy_execution.ExecutionAdmissionError as err:
                print(json.dumps({
                    "status": "admission_rejected",
                    "detail": str(err),
                    "usedRealUpstreamModules": True,
                    "pythonStubSize": stub_sz,
                    "pythonLayoutDigest": live["layout_digest"],
                    "pythonCandidateCount": len(live["candidates"]),
                }))
        """

      let inputData = try JSONSerialization.data(withJSONObject: inputObject)
      let outputData = try Self.runPython310(script: script, stdinData: inputData)
      let decoded = try JSONDecoder().decode(PythonDifferentialResult.self, from: outputData)
      XCTAssertEqual(decoded.usedRealUpstreamModules, true)
      return decoded
    }

    static func runPython310(
      script: String,
      arguments: [String] = [],
      stdinData: Data? = nil
    ) throws -> Data {
      let pythonPath = try resolvePython310Path()
      let process = Process()
      process.executableURL = URL(fileURLWithPath: pythonPath)
      process.arguments = ["-c", script] + arguments
      let stdinPipe = Pipe()
      let stdoutPipe = Pipe()
      let stderrPipe = Pipe()
      if stdinData != nil {
        process.standardInput = stdinPipe
      }
      process.standardOutput = stdoutPipe
      process.standardError = stderrPipe
      try process.run()
      if let stdinData {
        stdinPipe.fileHandleForWriting.write(stdinData)
        try stdinPipe.fileHandleForWriting.close()
      }
      let outputData = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
      let errorData = stderrPipe.fileHandleForReading.readDataToEndOfFile()
      process.waitUntilExit()
      guard process.terminationStatus == 0 else {
        let stderrText = String(decoding: errorData, as: UTF8.self)
        XCTFail("Python differential harness failed (\(process.terminationStatus)): \(stderrText)")
        throw NSError(domain: "PythonDifferential", code: Int(process.terminationStatus))
      }
      return outputData
    }

    private static func resolvePython310Path() throws -> String {
      var candidates = [String]()
      if let override = ProcessInfo.processInfo.environment["OMARCHY_TEST_PYTHON3"],
        !override.isEmpty
      {
        candidates.append(override)
      }
      if let pathEnv = ProcessInfo.processInfo.environment["PATH"] {
        for dir in pathEnv.split(separator: ":") {
          candidates.append(String(dir) + "/python3")
        }
      }
      candidates.append(contentsOf: [
        "/opt/homebrew/bin/python3",
        "/usr/local/bin/python3",
        "/usr/bin/python3",
      ])
      var seen = Set<String>()
      for candidate in candidates where seen.insert(candidate).inserted {
        guard FileManager.default.isExecutableFile(atPath: candidate) else { continue }
        let check = Process()
        check.executableURL = URL(fileURLWithPath: candidate)
        check.arguments = [
          "-c", "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)",
        ]
        check.standardOutput = FileHandle.nullDevice
        check.standardError = FileHandle.nullDevice
        if (try? check.run()) != nil {
          check.waitUntilExit()
          if check.terminationStatus == 0 {
            return candidate
          }
        }
      }
      throw XCTSkip("Python 3.10+ interpreter unavailable for differential parity check")
    }

    // MARK: - Helpers

    private static var repoRoot: URL {
      URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
    }

    private static func firmware(deviceClass: String, chipID: UInt32) -> HostFirmwareProfile {
      HostFirmwareProfile(
        deviceClass: deviceClass,
        chipID: chipID,
        systemFirmwareVersion: "mBoot-18000.161.10",
        macOSVersion: "26.6.2",
        sfrRestoreVersion: "25.7.83.0.0,0"
      )
    }

    private static func makePlanIdentity() throws -> PinnedAsahiPlanIdentity {
      try PinnedAsahiPlanIdentity(
        engineVersion: "v0.9.2-omarchy.20261216.12a0cadddbbd",
        engineDigest: "sha256:" + String(repeating: "d", count: 64),
        metadataDigest: "sha256:" + String(repeating: "e", count: 64),
        payloadDigest: "sha256:" + String(repeating: "f", count: 64)
      )
    }

    private static func makeCatalogPayload(
      deviceIdentifier: String,
      engineVersion: String,
      engineDigest: String,
      metadataDigest: String,
      payloadDigest: String
    ) throws -> Data {
      let json: [String: Any] = [
        "schemaVersion": 4,
        "sequence": 42,
        "channel": "edge",
        "issuedAt": "2026-12-01T00:00:00Z",
        "expiresAt": "2027-06-01T00:00:00Z",
        "models": [
          [
            "deviceIdentifier": deviceIdentifier,
            "status": "enabled",
            "asahiInstallerTag": "v0.9.2",
            "asahiInstallerRevision": String(repeating: "a", count: 40),
            "asahiInstallerDataRevision": String(repeating: "b", count: 40),
            "downstreamRevision": String(repeating: "c", count: 40),
            "evidenceRevision": "2026.12.16-test",
            "engineVersion": engineVersion,
            "engineDigest": engineDigest,
            "metadataDigest": metadataDigest,
            "payloadDigest": payloadDigest,
            "engineArtifact": [
              "sourceURL": "https://example.invalid/engine.tar.gz",
              "fileName": "engine.tar.gz",
              "sizeBytes": 17_923_506,
            ],
            "metadataArtifact": [
              "sourceURL": "https://example.invalid/metadata.json",
              "fileName": "metadata.json",
              "sizeBytes": 1_024,
            ],
            "payloadArtifact": [
              "sourceURL": "https://example.invalid/payload.zip",
              "fileName": "payload.zip",
              "sizeBytes": 3_500_000_000,
            ],
          ]
        ],
      ]
      return try JSONSerialization.data(withJSONObject: json, options: [.sortedKeys])
    }

    func
      testFirmwareCatalogApplyingResolvedBoardHardwareProfileRespectsCompiledCeilingAndStubParity()
      throws
    {
      XCTAssertEqual(FirmwareCatalog.current.applying(nil), FirmwareCatalog.current)

      let ipswURL = try XCTUnwrap(
        URL(
          string:
            "https://updates.cdn-apple.com/2026SummerFCS/fullrestores/140-75212/A2A24B94-1FC1-45A3-93F7-C51B02AF1F4D/UniversalMac_26.6.2_25G83_Restore.ipsw"
        )
      )
      // 1. Uncompiled board (`apple,j575d`) and uncompiled chip (`0x6032`) MUST
      //    stay refused even when present in a signed Schema-5 `hardwareProfiles` block.
      let uncompiledProfile = ResolvedBoardHardwareProfile(
        deviceIdentifier: "apple,j999z",
        profile: BoardHardwareProfile(
          deviceIdentifier: "apple,j999z",
          displayName: "Future Mac",
          chipIdentifier: "0x9999",
          minMacOSVersion: "26.6.2"
        ),
        chip: ChipHardwareProfile(chipIdentifier: "0x9999", minMacOSVersion: "26.6"),
        ipsws: [
          IPSWDescriptor(
            version: "26.6.2",
            minMacOSVersion: "26.0",
            minIBootVersion: "mBoot-18000.161.10",
            minSFRVersion: "25.7.83.0.0,0",
            expertOnly: false,
            deviceIdentifiers: ["apple,j999z"],
            url: ipswURL
          )
        ],
        allowsCustomBootArguments: false
      )
      let afterUncompiled = FirmwareCatalog.current.applying(uncompiledProfile)
      let uncompiledHost = HostFirmwareProfile(
        deviceClass: "j999zap",
        chipID: 0x9999,
        systemFirmwareVersion: "mBoot-18000.161.10",
        macOSVersion: "26.6.2",
        sfrRestoreVersion: "25.7.83.0.0,0"
      )
      XCTAssertFalse(FirmwareCatalog.current.isSupported(host: uncompiledHost))
      XCTAssertFalse(afterUncompiled.isSupported(host: uncompiledHost))
      XCTAssertNil(afterUncompiled.devices["j999zap"])
      XCTAssertNil(afterUncompiled.chipMinimumVersions[0x9999])
      XCTAssertEqual(afterUncompiled, FirmwareCatalog.current)

      // 2. Compiled board floor can only be tightened, never weakened.
      let attemptWeaken = ResolvedBoardHardwareProfile(
        deviceIdentifier: "apple,j700",
        profile: BoardHardwareProfile(
          deviceIdentifier: "apple,j700",
          displayName: "MacBook Neo",
          chipIdentifier: "0x8140",
          minMacOSVersion: "13.0"
        ),
        chip: ChipHardwareProfile(chipIdentifier: "0x8140", minMacOSVersion: "11.0"),
        ipsws: [],
        allowsCustomBootArguments: true
      )
      let tightened = ResolvedBoardHardwareProfile(
        deviceIdentifier: "apple,j700",
        profile: BoardHardwareProfile(
          deviceIdentifier: "apple,j700",
          displayName: "MacBook Neo",
          chipIdentifier: "0x8140",
          minMacOSVersion: "26.6.2"
        ),
        chip: ChipHardwareProfile(chipIdentifier: "0x8140", minMacOSVersion: "26.6.2"),
        ipsws: [],
        allowsCustomBootArguments: true
      )
      let afterWeaken = FirmwareCatalog.current.applying(attemptWeaken)
      XCTAssertEqual(afterWeaken.devices["j700ap"]?.minimumVersion, "26.6")
      XCTAssertEqual(afterWeaken.chipMinimumVersions[0x8140], "26.6")

      let afterTighten = FirmwareCatalog.current.applying(tightened)
      XCTAssertEqual(afterTighten.devices["j700ap"]?.minimumVersion, "26.6.2")
      XCTAssertEqual(afterTighten.chipMinimumVersions[0x8140], "26.6.2")

      // 3. J613 counterexample: raising signed board floor to `26.6.2` while
      //    `supported_fw` still includes `"14.8.3"` would make Swift pick `26.6.2`
      //    while Python execution picks `14.8.3`. `NativeInstallPlanner.inspect`
      //    MUST fail closed with `signedProfileFirmwareSelectionDivergence`.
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
      let j613Bundle = try RawDiskutilBundle.cleanDisk(
        diskGB: 512, macOSFreeGB: 250, macOSVersion: j613Host.macOSVersion
      )
      let j613Topology = try j613Bundle.probeTopology(macOSVersion: j613Host.macOSVersion)
      let dualFirmwareMeta = InstallerPayloadMetadata(
        defaultOSName: "Omarchy",
        supportedFirmware: ["14.8.3", "26.6.2"],
        partitions: InstallerPayloadMetadata.bundledDefault.partitions
      )
      let planner = NativeInstallPlanner(signedHardwareProfile: j613RaisedProfile)
      XCTAssertThrowsError(
        try planner.inspect(
          topology: j613Topology,
          firmware: j613Host,
          metadata: dualFirmwareMeta,
          requireFirmwareEligibility: true
        )
      ) { error in
        XCTAssertEqual(
          error as? NativePlanningError,
          .signedProfileFirmwareSelectionDivergence(
            compiledVersion: "14.8.3",
            profileVersion: "26.6.2"
          )
        )
        XCTAssertNotNil(NativeInstallPlanner.engineFailureNotice(for: error))
      }

      // When `supported_fw` restricts to `["26.6.2"]`, BOTH compiled and signed
      // select `6 GB` and native planning succeeds cleanly.
      let matching26Meta = InstallerPayloadMetadata(
        defaultOSName: "Omarchy",
        supportedFirmware: ["26.6.2"],
        partitions: InstallerPayloadMetadata.bundledDefault.partitions
      )
      let output = try planner.inspect(
        topology: j613Topology,
        firmware: j613Host,
        metadata: matching26Meta,
        requireFirmwareEligibility: true
      )
      XCTAssertEqual(output.stubSizeBytes, FirmwareCatalog.macOS26StubSizeBytes)

      // 4. Equal-stub-size IPSW exclusion (J700 with `["26.6", "26.6.2"]` where
      //    signed profile marks `26.6.2` `expertOnly: true`): both stub sizes
      //    are `6 GB`, yet compiled Python would install `26.6.2` while the
      //    signed profile restricts it to `26.6`. MUST fail closed!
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
      let j700Restrict2662Profile = ResolvedBoardHardwareProfile(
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
            url: ipswURL
          ),
        ],
        allowsCustomBootArguments: true
      )
      let j700DualMeta = InstallerPayloadMetadata(
        defaultOSName: "Omarchy",
        supportedFirmware: ["26.6", "26.6.2"],
        partitions: InstallerPayloadMetadata.bundledDefault.partitions
      )
      let j700Planner = NativeInstallPlanner(signedHardwareProfile: j700Restrict2662Profile)
      XCTAssertThrowsError(
        try j700Planner.inspect(
          topology: j613Topology,
          firmware: j700Host,
          metadata: j700DualMeta,
          requireFirmwareEligibility: true
        )
      ) { error in
        XCTAssertEqual(
          error as? NativePlanningError,
          .signedProfileFirmwareSelectionDivergence(
            compiledVersion: "26.6.2",
            profileVersion: "26.6"
          )
        )
        XCTAssertNotNil(NativeInstallPlanner.engineFailureNotice(for: error))
      }
    }
  }

  // MARK: - Raw `diskutil` Plist Bundle Shared by Swift `StorageTopologyProbe` & Python

  private struct RawDiskutilBundle: StorageTopologyCommandRunning, MountedSystemVolumeInspecting {
    struct MountedVolumeState: Sendable {
      let hasLibrary: Bool
      let productVersion: String?
    }

    let rootInfo: Data
    let internalPhysicalList: Data
    let diskInfo: [String: Data]
    let partitionInfo: [String: Data]
    let apfsList: Data
    let apfsVolumeGroups: Data
    let resizeLimits: [String: Data]
    let mountedVolumes: [String: MountedVolumeState]

    func probeTopology(macOSVersion: String) throws -> StorageTopology {
      try StorageTopologyProbe(
        commands: self,
        mountedVolumes: self,
        operatingSystemVersion: { macOSVersion }
      ).probe()
    }

    func run(_ command: StorageTopologyCommand) throws -> Data {
      switch command {
      case .rootDiskInfo:
        return rootInfo
      case .internalPhysicalDisks:
        return internalPhysicalList
      case .diskInfo(let disk):
        guard let data = diskInfo[disk.rawValue] else {
          throw AppleSiliconHostInspectionError.invalidCommandResponse(
            "missing-disk-\(disk.rawValue)")
        }
        return data
      case .partitionInfo(let part):
        guard let data = partitionInfo[part.rawValue] else {
          throw AppleSiliconHostInspectionError.invalidCommandResponse(
            "missing-part-\(part.rawValue)")
        }
        return data
      case .apfsListAll:
        return apfsList
      case .apfsListVolumeGroupsAll:
        return apfsVolumeGroups
      case .apfsResizeLimits(let container):
        guard let data = resizeLimits[container.rawValue] else {
          throw AppleSiliconHostInspectionError.invalidCommandResponse(
            "missing-limits-\(container.rawValue)"
          )
        }
        return data
      case .apfsListSnapshots:
        return try Self.xmlPlist(["Snapshots": []])
      }
    }

    func libraryState(atMountPoint mountPoint: String) -> MountedSystemLibraryState {
      guard let state = mountedVolumes[mountPoint] else { return .absent }
      return state.hasLibrary ? .present : .absent
    }

    func productVersionResult(atMountPoint mountPoint: String) -> MountedSystemVersionResult {
      guard let version = mountedVolumes[mountPoint]?.productVersion else { return .notFound }
      return .found(version)
    }

    func jsonPayload() -> [String: Any] {
      var mountedJSON = [String: [String: Any]]()
      for (path, state) in mountedVolumes {
        var entry: [String: Any] = ["hasLibrary": state.hasLibrary]
        if let version = state.productVersion {
          entry["productVersion"] = version
        }
        mountedJSON[path] = entry
      }
      return [
        "root_info": rootInfo.base64EncodedString(),
        "internal_physical_list": internalPhysicalList.base64EncodedString(),
        "disk_info": diskInfo.mapValues { $0.base64EncodedString() },
        "partition_info": partitionInfo.mapValues { $0.base64EncodedString() },
        "apfs_list": apfsList.base64EncodedString(),
        "apfs_volumegroups": apfsVolumeGroups.base64EncodedString(),
        "resize_limits": resizeLimits.mapValues { $0.base64EncodedString() },
        "mounted_volumes": mountedJSON,
      ]
    }

    static func fromFixtureDirectory(_ directory: URL) throws -> RawDiskutilBundle {
      let rootInfo = try Data(contentsOf: directory.appendingPathComponent("info-root.plist"))
      let list = try Data(contentsOf: directory.appendingPathComponent("list.plist"))
      let apfsList = try Data(contentsOf: directory.appendingPathComponent("apfs-list.plist"))
      let vg = try Data(contentsOf: directory.appendingPathComponent("apfs-volumegroups.plist"))
      let limits = try Data(contentsOf: directory.appendingPathComponent("macos-limits.plist"))

      let rootPlist = try XCTUnwrap(
        PropertyListSerialization.propertyList(from: rootInfo, format: nil) as? [String: Any]
      )
      let rootContainer = try XCTUnwrap(rootPlist["APFSContainerReference"] as? String)
      let stores = try XCTUnwrap(rootPlist["APFSPhysicalStores"] as? [[String: Any]])
      let rootStore = try XCTUnwrap(stores.first?["APFSPhysicalStore"] as? String)

      var diskInfo = [String: Data]()
      var partitionInfo = [String: Data]()
      let infoDir = directory.appendingPathComponent("info", isDirectory: true)
      for file in try FileManager.default.contentsOfDirectory(
        at: infoDir, includingPropertiesForKeys: nil
      ) where file.pathExtension == "plist" {
        let name = file.deletingPathExtension().lastPathComponent
        let data = try Data(contentsOf: file)
        if APFSContainerIdentifier(name) != nil {
          diskInfo[name] = data
        } else {
          partitionInfo[name] = data
        }
      }
      return RawDiskutilBundle(
        rootInfo: rootInfo,
        internalPhysicalList: list,
        diskInfo: diskInfo,
        partitionInfo: partitionInfo,
        apfsList: apfsList,
        apfsVolumeGroups: vg,
        resizeLimits: [rootContainer: limits, rootStore: limits],
        mountedVolumes: [:]
      )
    }

    static func cleanDisk(
      diskGB: UInt64,
      macOSFreeGB: UInt64,
      macOSVersion: String
    ) throws -> RawDiskutilBundle {
      let gb: UInt64 = 1_000_000_000
      let diskSize = diskGB * gb
      let iscSize: UInt64 = 524_288_000
      let recoverySize: UInt64 = 5_368_664_064
      let recoveryOffset = diskSize - recoverySize - 1_048_576
      let macOSOffset: UInt64 = 24_576 + iscSize
      let macOSSize = recoveryOffset - macOSOffset
      let free = macOSFreeGB * gb
      let used = macOSSize > free ? macOSSize - free : 0
      return try buildBundle(
        diskSize: diskSize,
        macOSOffset: macOSOffset,
        macOSSize: macOSSize,
        macOSCeiling: macOSSize,
        macOSFree: free,
        macOSPreferredMin: min(macOSSize, used + gb),
        macOSNoGuardMin: min(macOSSize, used),
        recoveryIdentifier: "disk0s3",
        recoveryOffset: recoveryOffset,
        recoverySize: recoverySize,
        extraPartitions: [],
        extraContainers: [],
        extraVolumeGroups: [],
        extraLimits: [:],
        mountedVolumes: [:]
      )
    }

    static func freeSpaceDisk(
      diskGB: UInt64,
      freeGB: UInt64,
      macOSVersion: String
    ) throws -> RawDiskutilBundle {
      let gb: UInt64 = 1_000_000_000
      let diskSize = diskGB * gb
      let iscSize: UInt64 = 524_288_000
      let recoverySize: UInt64 = 5_368_664_064
      let recoveryOffset = diskSize - recoverySize - 1_048_576
      let freeBytes = freeGB * gb + 123_456  // intentionally unaligned to test align_down
      let macOSOffset: UInt64 = 24_576 + iscSize
      let macOSSize = recoveryOffset - freeBytes - macOSOffset
      let containerFree: UInt64 = 150 * gb
      return try buildBundle(
        diskSize: diskSize,
        macOSOffset: macOSOffset,
        macOSSize: macOSSize,
        macOSCeiling: macOSSize,
        macOSFree: containerFree,
        macOSPreferredMin: macOSSize - containerFree + gb,
        macOSNoGuardMin: macOSSize - containerFree,
        recoveryIdentifier: "disk0s3",
        recoveryOffset: recoveryOffset,
        recoverySize: recoverySize,
        extraPartitions: [],
        extraContainers: [],
        extraVolumeGroups: [],
        extraLimits: [:],
        mountedVolumes: [:]
      )
    }

    /// Exact B1 counterexample: 512 GB disk + 6 GB interrupted stub (`disk0s3`)
    /// with 3 GB free inside the stub container.
    static func interrupted6GBStubDisk(
      mounted: Bool,
      hasLibrary: Bool,
      productVersion: String?,
      macOSVersion: String
    ) throws -> RawDiskutilBundle {
      let gb: UInt64 = 1_000_000_000
      let diskSize: UInt64 = 512 * gb
      let iscSize: UInt64 = 524_288_000
      let stubSize = FirmwareCatalog.macOS26StubSizeBytes
      let recoverySize: UInt64 = 5_368_664_064
      let recoveryOffset = diskSize - recoverySize - 1_048_576
      let stubOffset = recoveryOffset - stubSize
      let macOSOffset: UInt64 = 24_576 + iscSize
      let macOSSize = stubOffset - macOSOffset
      let macOSFree: UInt64 = 220 * gb
      let stubFree: UInt64 = 3 * gb
      let stubMount = "/Volumes/InterruptedStub"

      let stubPartition: [String: Any] = [
        "DeviceIdentifier": "disk0s3",
        "ParentWholeDisk": "disk0",
        "Content": "Apple_APFS",
        "DiskUUID": "33333333-3333-3333-3333-333333333333",
        "PartitionMapPartitionOffset": stubOffset,
        "Size": stubSize,
        "VolumeName": "",
      ]
      var sysVol: [String: Any] = [
        "DeviceIdentifier": "disk4s1",
        "APFSVolumeUUID": "44444444-4444-4444-4444-444444444441",
        "Name": "Omarchy",
        "Roles": ["System"],
        "CapacityInUse": 400_000_000,
      ]
      if mounted {
        sysVol["MountPoint"] = stubMount
      }
      let stubContainer: [String: Any] = [
        "ContainerReference": "disk4",
        "APFSContainerUUID": "44444444-4444-4444-4444-444444444440",
        "DesignatedPhysicalStore": "disk0s3",
        "CapacityCeiling": stubSize,
        "CapacityFree": stubFree,
        "PhysicalStores": [
          ["DeviceIdentifier": "disk0s3", "DiskUUID": "33333333-3333-3333-3333-333333333333"]
        ],
        "Volumes": [
          sysVol,
          [
            "DeviceIdentifier": "disk4s2",
            "APFSVolumeUUID": "44444444-4444-4444-4444-444444444442",
            "Name": "Omarchy - Data",
            "Roles": ["Data"],
          ],
          [
            "DeviceIdentifier": "disk4s3",
            "APFSVolumeUUID": "44444444-4444-4444-4444-444444444443",
            "Name": "Preboot",
            "Roles": ["Preboot"],
          ],
          [
            "DeviceIdentifier": "disk4s4",
            "APFSVolumeUUID": "44444444-4444-4444-4444-444444444444",
            "Name": "Recovery",
            "Roles": ["Recovery"],
          ],
        ],
      ]
      let stubVG: [String: Any] = [
        "ContainerReference": "disk4",
        "APFSContainerUUID": "44444444-4444-4444-4444-444444444440",
        "VolumeGroups": [
          [
            "APFSVolumeGroupUUID": "55555555-5555-5555-5555-555555555555",
            "Volumes": [
              [
                "DeviceIdentifier": "disk4s1",
                "DiskUUID": "44444444-4444-4444-4444-444444444441",
                "Role": "System",
              ],
              [
                "DeviceIdentifier": "disk4s2",
                "DiskUUID": "44444444-4444-4444-4444-444444444442",
                "Role": "Data",
              ],
            ],
          ]
        ],
      ]
      let stubLimits = try xmlPlist([
        "MinimumSizePreferred": 3_500_000_000,
        "MinimumSizeNoGuard": 3_000_000_000,
        "CurrentSize": stubSize,
        "ContainerCurrentSize": stubSize,
        "MaximumSize": stubSize,
      ])
      return try buildBundle(
        diskSize: diskSize,
        macOSOffset: macOSOffset,
        macOSSize: macOSSize,
        macOSCeiling: macOSSize,
        macOSFree: macOSFree,
        macOSPreferredMin: macOSSize - macOSFree + gb,
        macOSNoGuardMin: macOSSize - macOSFree,
        recoveryIdentifier: "disk0s4",
        recoveryOffset: recoveryOffset,
        recoverySize: recoverySize,
        extraPartitions: [stubPartition],
        extraContainers: [stubContainer],
        extraVolumeGroups: [stubVG],
        extraLimits: ["disk4": stubLimits, "disk0s3": stubLimits],
        mountedVolumes: mounted
          ? [stubMount: MountedVolumeState(hasLibrary: hasLibrary, productVersion: productVersion)]
          : [:]
      )
    }

    static func existingInstallWithAbsorbedFreeSpace(
      macOSVersion: String
    ) throws -> RawDiskutilBundle {
      let gib: UInt64 = 1_073_741_824
      let mib: UInt64 = 1_048_576
      let iscSize: UInt64 = 524_288_000
      let macOSOffset: UInt64 = 24_576 + iscSize
      let stubStart: UInt64 = 600 * gib
      let leadingFree: UInt64 = 64 * mib
      let trailingFree: UInt64 = 32 * mib
      let macOSSize = stubStart - leadingFree - macOSOffset
      let stubSize = FirmwareCatalog.defaultStubSizeBytes
      let espSize: UInt64 = 524_288_000
      let bootSize: UInt64 = 2 * gib
      let rootSize: UInt64 = 120 * gib
      let espOffset = stubStart + stubSize
      let bootOffset = espOffset + espSize
      let rootOffset = bootOffset + bootSize
      let recoveryOffset = rootOffset + rootSize + trailingFree
      let recoverySize: UInt64 = 5_368_664_064
      let diskSize = recoveryOffset + recoverySize + mib
      let stubMount = "/Volumes/OmarchyStub"

      let extraPartitions: [[String: Any]] = [
        [
          "DeviceIdentifier": "disk0s3",
          "ParentWholeDisk": "disk0",
          "Content": "Apple_APFS",
          "DiskUUID": "33333333-3333-3333-3333-333333333333",
          "PartitionMapPartitionOffset": stubStart,
          "Size": stubSize,
          "VolumeName": "",
        ],
        [
          "DeviceIdentifier": "disk0s4",
          "ParentWholeDisk": "disk0",
          "Content": "EFI",
          "DiskUUID": "44444444-4444-4444-4444-444444444444",
          "PartitionMapPartitionOffset": espOffset,
          "Size": espSize,
          "VolumeName": "EFI - OMARC",
        ],
        [
          "DeviceIdentifier": "disk0s5",
          "ParentWholeDisk": "disk0",
          "Content": "Linux Filesystem",
          "DiskUUID": "55555555-5555-5555-5555-555555555555",
          "PartitionMapPartitionOffset": bootOffset,
          "Size": bootSize,
          "VolumeName": "",
        ],
        [
          "DeviceIdentifier": "disk0s6",
          "ParentWholeDisk": "disk0",
          "Content": "Linux Filesystem",
          "DiskUUID": "66666666-6666-6666-6666-666666666666",
          "PartitionMapPartitionOffset": rootOffset,
          "Size": rootSize,
          "VolumeName": "",
        ],
      ]
      let stubContainer: [String: Any] = [
        "ContainerReference": "disk4",
        "APFSContainerUUID": "A2222222-2222-2222-2222-222222222222",
        "DesignatedPhysicalStore": "disk0s3",
        "CapacityCeiling": stubSize,
        "CapacityFree": 1_400_000_000,
        "PhysicalStores": [
          ["DeviceIdentifier": "disk0s3", "DiskUUID": "33333333-3333-3333-3333-333333333333"]
        ],
        "Volumes": [
          [
            "DeviceIdentifier": "disk4s2",
            "APFSVolumeUUID": "63B71518-D744-444E-AA61-BE6DE935E201",
            "Name": "Omarchy",
            "Roles": ["System"],
            "MountPoint": stubMount,
          ],
          [
            "DeviceIdentifier": "disk4s1",
            "APFSVolumeUUID": "63B71518-D744-444E-AA61-BE6DE935E202",
            "Name": "Omarchy - Data",
            "Roles": ["Data"],
          ],
          [
            "DeviceIdentifier": "disk4s3",
            "APFSVolumeUUID": "63B71518-D744-444E-AA61-BE6DE935E203",
            "Name": "Preboot",
            "Roles": ["Preboot"],
          ],
          [
            "DeviceIdentifier": "disk4s4",
            "APFSVolumeUUID": "63B71518-D744-444E-AA61-BE6DE935E204",
            "Name": "Recovery",
            "Roles": ["Recovery"],
          ],
        ],
      ]
      let stubVG: [String: Any] = [
        "ContainerReference": "disk4",
        "APFSContainerUUID": "A2222222-2222-2222-2222-222222222222",
        "VolumeGroups": [
          [
            "APFSVolumeGroupUUID": "63B71518-D744-444E-AA61-BE6DE935E205",
            "Volumes": [
              [
                "DeviceIdentifier": "disk4s2",
                "DiskUUID": "63B71518-D744-444E-AA61-BE6DE935E201",
                "Role": "System",
              ],
              [
                "DeviceIdentifier": "disk4s1",
                "DiskUUID": "63B71518-D744-444E-AA61-BE6DE935E202",
                "Role": "Data",
              ],
            ],
          ]
        ],
      ]
      return try buildBundle(
        diskSize: diskSize,
        macOSOffset: macOSOffset,
        macOSSize: macOSSize,
        macOSCeiling: macOSSize,
        macOSFree: 200 * gib,
        macOSPreferredMin: macOSSize - 180 * gib,
        macOSNoGuardMin: macOSSize - 190 * gib,
        recoveryIdentifier: "disk0s7",
        recoveryOffset: recoveryOffset,
        recoverySize: recoverySize,
        extraPartitions: extraPartitions,
        extraContainers: [stubContainer],
        extraVolumeGroups: [stubVG],
        extraLimits: [:],
        mountedVolumes: [
          stubMount: MountedVolumeState(hasLibrary: false, productVersion: "13.5")
        ]
      )
    }

    static func bareStubDisk(macOSVersion: String) throws -> RawDiskutilBundle {
      let diskSize: UInt64 = 1_000_000_000_000
      let iscSize: UInt64 = 524_288_000
      let macOSOffset: UInt64 = 24_576 + iscSize
      let macOSSize: UInt64 = 699_000_000_000
      let stubOffset: UInt64 = 700_000_000_000
      let stubSize = FirmwareCatalog.defaultStubSizeBytes
      let recoveryOffset: UInt64 = 994_000_000_000
      let recoverySize: UInt64 = 5_368_664_064

      let stubPart: [String: Any] = [
        "DeviceIdentifier": "disk0s3",
        "ParentWholeDisk": "disk0",
        "Content": "Apple_APFS",
        "DiskUUID": "33333333-3333-3333-3333-333333333333",
        "PartitionMapPartitionOffset": stubOffset,
        "Size": stubSize,
        "VolumeName": "",
      ]
      let stubContainer: [String: Any] = [
        "ContainerReference": "disk4",
        "APFSContainerUUID": "44444444-4444-4444-4444-444444444444",
        "DesignatedPhysicalStore": "disk0s3",
        "CapacityCeiling": stubSize,
        "CapacityFree": stubSize - 10_000_000,
        "PhysicalStores": [
          ["DeviceIdentifier": "disk0s3", "DiskUUID": "33333333-3333-3333-3333-333333333333"]
        ],
        "Volumes": [
          [
            "DeviceIdentifier": "disk4s1",
            "APFSVolumeUUID": "55555555-5555-5555-5555-555555555555",
            "Name": "Omarchy",
            "Roles": [],
          ]
        ],
      ]
      let stubLimits = try xmlPlist([
        "MinimumSizePreferred": 500_000_000,
        "MinimumSizeNoGuard": 400_000_000,
        "CurrentSize": stubSize,
        "ContainerCurrentSize": stubSize,
        "MaximumSize": stubSize,
      ])
      return try buildBundle(
        diskSize: diskSize,
        macOSOffset: macOSOffset,
        macOSSize: macOSSize,
        macOSCeiling: macOSSize,
        macOSFree: 400_000_000_000,
        macOSPreferredMin: 310_000_000_000,
        macOSNoGuardMin: 300_000_000_000,
        recoveryIdentifier: "disk0s7",
        recoveryOffset: recoveryOffset,
        recoverySize: recoverySize,
        extraPartitions: [stubPart],
        extraContainers: [stubContainer],
        extraVolumeGroups: [],
        extraLimits: ["disk4": stubLimits, "disk0s3": stubLimits],
        mountedVolumes: [:]
      )
    }

    static func partialInstallDisk(macOSVersion: String) throws -> RawDiskutilBundle {
      let gib: UInt64 = 1_073_741_824
      let diskSize: UInt64 = 1_000_000_000_000
      let iscSize: UInt64 = 524_288_000
      let macOSOffset: UInt64 = 24_576 + iscSize
      let macOSSize: UInt64 = 699_000_000_000
      let stubOffset: UInt64 = 700_000_000_000
      let stubSize = FirmwareCatalog.defaultStubSizeBytes
      let espOffset = stubOffset + stubSize
      let espSize: UInt64 = 524_288_000
      let bootOffset = espOffset + espSize
      let bootSize: UInt64 = 2 * gib
      let recoveryOffset: UInt64 = 994_000_000_000
      let recoverySize: UInt64 = 5_368_664_064
      let stubMount = "/Volumes/PartialStub"

      let extraPartitions: [[String: Any]] = [
        [
          "DeviceIdentifier": "disk0s3",
          "ParentWholeDisk": "disk0",
          "Content": "Apple_APFS",
          "DiskUUID": "33333333-3333-3333-3333-333333333333",
          "PartitionMapPartitionOffset": stubOffset,
          "Size": stubSize,
          "VolumeName": "",
        ],
        [
          "DeviceIdentifier": "disk0s4",
          "ParentWholeDisk": "disk0",
          "Content": "EFI",
          "DiskUUID": "44444444-4444-4444-4444-444444444444",
          "PartitionMapPartitionOffset": espOffset,
          "Size": espSize,
          "VolumeName": "EFI - OMARC",
        ],
        [
          "DeviceIdentifier": "disk0s5",
          "ParentWholeDisk": "disk0",
          "Content": "Linux Filesystem",
          "DiskUUID": "55555555-5555-5555-5555-555555555555",
          "PartitionMapPartitionOffset": bootOffset,
          "Size": bootSize,
          "VolumeName": "",
        ],
      ]
      let stubContainer: [String: Any] = [
        "ContainerReference": "disk4",
        "APFSContainerUUID": "66666666-6666-6666-6666-666666666666",
        "DesignatedPhysicalStore": "disk0s3",
        "CapacityCeiling": stubSize,
        "CapacityFree": 1_400_000_000,
        "PhysicalStores": [
          ["DeviceIdentifier": "disk0s3", "DiskUUID": "33333333-3333-3333-3333-333333333333"]
        ],
        "Volumes": [
          [
            "DeviceIdentifier": "disk4s1",
            "APFSVolumeUUID": "77777777-7777-7777-7777-777777777771",
            "Name": "Omarchy",
            "Roles": ["System"],
            "MountPoint": stubMount,
          ],
          [
            "DeviceIdentifier": "disk4s2",
            "APFSVolumeUUID": "77777777-7777-7777-7777-777777777772",
            "Name": "Omarchy - Data",
            "Roles": ["Data"],
          ],
          [
            "DeviceIdentifier": "disk4s3",
            "APFSVolumeUUID": "77777777-7777-7777-7777-777777777773",
            "Name": "Preboot",
            "Roles": ["Preboot"],
          ],
          [
            "DeviceIdentifier": "disk4s4",
            "APFSVolumeUUID": "77777777-7777-7777-7777-777777777774",
            "Name": "Recovery",
            "Roles": ["Recovery"],
          ],
        ],
      ]
      let stubVG: [String: Any] = [
        "ContainerReference": "disk4",
        "APFSContainerUUID": "66666666-6666-6666-6666-666666666666",
        "VolumeGroups": [
          [
            "APFSVolumeGroupUUID": "77777777-7777-7777-7777-777777777777",
            "Volumes": [
              [
                "DeviceIdentifier": "disk4s1",
                "DiskUUID": "77777777-7777-7777-7777-777777777771",
                "Role": "System",
              ],
              [
                "DeviceIdentifier": "disk4s2",
                "DiskUUID": "77777777-7777-7777-7777-777777777772",
                "Role": "Data",
              ],
            ],
          ]
        ],
      ]
      return try buildBundle(
        diskSize: diskSize,
        macOSOffset: macOSOffset,
        macOSSize: macOSSize,
        macOSCeiling: macOSSize,
        macOSFree: 400_000_000_000,
        macOSPreferredMin: 310_000_000_000,
        macOSNoGuardMin: 300_000_000_000,
        recoveryIdentifier: "disk0s7",
        recoveryOffset: recoveryOffset,
        recoverySize: recoverySize,
        extraPartitions: extraPartitions,
        extraContainers: [stubContainer],
        extraVolumeGroups: [stubVG],
        extraLimits: [:],
        mountedVolumes: [
          stubMount: MountedVolumeState(hasLibrary: false, productVersion: "13.5")
        ]
      )
    }

    private static func buildBundle(
      diskSize: UInt64,
      macOSOffset: UInt64,
      macOSSize: UInt64,
      macOSCeiling: UInt64,
      macOSFree: UInt64,
      macOSPreferredMin: UInt64,
      macOSNoGuardMin: UInt64,
      recoveryIdentifier: String,
      recoveryOffset: UInt64,
      recoverySize: UInt64,
      extraPartitions: [[String: Any]],
      extraContainers: [[String: Any]],
      extraVolumeGroups: [[String: Any]],
      extraLimits: [String: Data],
      mountedVolumes: [String: MountedVolumeState]
    ) throws -> RawDiskutilBundle {
      let iscPart: [String: Any] = [
        "DeviceIdentifier": "disk0s1",
        "ParentWholeDisk": "disk0",
        "Content": "Apple_APFS_ISC",
        "DiskUUID": "11111111-1111-1111-1111-111111111111",
        "PartitionMapPartitionOffset": UInt64(24_576),
        "Size": UInt64(524_288_000),
        "VolumeName": "",
      ]
      let macOSPart: [String: Any] = [
        "DeviceIdentifier": "disk0s2",
        "ParentWholeDisk": "disk0",
        "Content": "Apple_APFS",
        "DiskUUID": "22222222-2222-2222-2222-222222222222",
        "PartitionMapPartitionOffset": macOSOffset,
        "Size": macOSSize,
        "VolumeName": "",
      ]
      let recoveryPart: [String: Any] = [
        "DeviceIdentifier": recoveryIdentifier,
        "ParentWholeDisk": "disk0",
        "Content": "Apple_APFS_Recovery",
        "DiskUUID": "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
        "PartitionMapPartitionOffset": recoveryOffset,
        "Size": recoverySize,
        "VolumeName": "",
      ]
      let allParts = [iscPart, macOSPart] + extraPartitions + [recoveryPart]
      var partInfoData = [String: Data]()
      var listPartitions = [[String: Any]]()
      for part in allParts {
        let id = part["DeviceIdentifier"] as! String
        partInfoData[id] = try xmlPlist(part)
        listPartitions.append([
          "DeviceIdentifier": id,
          "Content": part["Content"] as! String,
          "Size": part["Size"] as! UInt64,
        ])
      }

      let macOSVGID = "EEEEEEEE-EEEE-EEEE-EEEE-EEEEEEEEEEEE"
      let rootInfo = try xmlPlist([
        "DeviceIdentifier": "disk3s1s1",
        "APFSContainerReference": "disk3",
        "APFSPhysicalStores": [["APFSPhysicalStore": "disk0s2"]],
        "Internal": true,
        "FileVault": true,
        "APFSContainerSize": macOSCeiling,
        "APFSContainerFree": macOSFree,
        "APFSVolumeGroupID": macOSVGID,
      ])
      let internalPhysicalList = try xmlPlist([
        "WholeDisks": ["disk0"],
        "AllDisksAndPartitions": [
          [
            "DeviceIdentifier": "disk0",
            "Content": "GUID_partition_scheme",
            "Size": diskSize,
            "Partitions": listPartitions,
          ]
        ],
      ])
      let disk0Info = try xmlPlist([
        "DeviceIdentifier": "disk0",
        "Internal": true,
        "WholeDisk": true,
        "VirtualOrPhysical": "Physical",
        "Content": "GUID_partition_scheme",
        "Size": diskSize,
        "DeviceTreePath": "IODeviceTree:/arm-io/ans",
      ])

      let macOSContainer: [String: Any] = [
        "ContainerReference": "disk3",
        "APFSContainerUUID": "CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC",
        "DesignatedPhysicalStore": "disk0s2",
        "CapacityCeiling": macOSCeiling,
        "CapacityFree": macOSFree,
        "PhysicalStores": [
          ["DeviceIdentifier": "disk0s2", "DiskUUID": "22222222-2222-2222-2222-222222222222"]
        ],
        "Volumes": [
          [
            "DeviceIdentifier": "disk3s1",
            "APFSVolumeUUID": "D1111111-1111-1111-1111-111111111111",
            "Name": "Macintosh HD",
            "Roles": ["System"],
          ],
          [
            "DeviceIdentifier": "disk3s5",
            "APFSVolumeUUID": "D2222222-2222-2222-2222-222222222222",
            "Name": "Macintosh HD - Data",
            "Roles": ["Data"],
          ],
          [
            "DeviceIdentifier": "disk3s2",
            "APFSVolumeUUID": "D3333333-3333-3333-3333-333333333333",
            "Name": "Preboot",
            "Roles": ["Preboot"],
          ],
          [
            "DeviceIdentifier": "disk3s3",
            "APFSVolumeUUID": "D4444444-4444-4444-4444-444444444444",
            "Name": "Recovery",
            "Roles": ["Recovery"],
          ],
        ],
      ]
      let macOSVG: [String: Any] = [
        "ContainerReference": "disk3",
        "APFSContainerUUID": "CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC",
        "VolumeGroups": [
          [
            "APFSVolumeGroupUUID": macOSVGID,
            "Volumes": [
              [
                "DeviceIdentifier": "disk3s1",
                "DiskUUID": "D1111111-1111-1111-1111-111111111111",
                "Role": "System",
              ],
              [
                "DeviceIdentifier": "disk3s5",
                "DiskUUID": "D2222222-2222-2222-2222-222222222222",
                "Role": "Data",
              ],
            ],
          ]
        ],
      ]
      let macOSLimits = try xmlPlist([
        "MinimumSizePreferred": macOSPreferredMin,
        "MinimumSizeNoGuard": macOSNoGuardMin,
        "CurrentSize": macOSCeiling,
        "ContainerCurrentSize": macOSCeiling,
        "MaximumSize": macOSSize,
      ])
      var limitsMap = extraLimits
      limitsMap["disk3"] = macOSLimits
      limitsMap["disk0s2"] = macOSLimits

      return RawDiskutilBundle(
        rootInfo: rootInfo,
        internalPhysicalList: internalPhysicalList,
        diskInfo: ["disk0": disk0Info],
        partitionInfo: partInfoData,
        apfsList: try xmlPlist(["Containers": [macOSContainer] + extraContainers]),
        apfsVolumeGroups: try xmlPlist(["Containers": [macOSVG] + extraVolumeGroups]),
        resizeLimits: limitsMap,
        mountedVolumes: mountedVolumes
      )
    }

    private static func xmlPlist(_ object: Any) throws -> Data {
      try PropertyListSerialization.data(fromPropertyList: object, format: .xml, options: 0)
    }
  }
#endif
