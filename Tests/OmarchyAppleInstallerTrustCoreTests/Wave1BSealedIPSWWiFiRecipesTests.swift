#if os(macOS)
  import CryptoKit
  import Foundation
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  final class Wave1BSealedIPSWWiFiRecipesTests: XCTestCase {
    private let url26B123 = URL(
      string:
        "https://updates.cdn-apple.com/2026FallFCS/c9671975-52db-4fb5-9af2-00217169ba8d/UniversalMac_27.2_26B123_Restore.ipsw"
    )!
    private let url25G83 = URL(
      string:
        "https://updates.cdn-apple.com/2026SummerFCS/fullrestores/140-75212/A2A24B94-1FC1-45A3-93F7-C51B02AF1F4D/UniversalMac_26.6.2_25G83_Restore.ipsw"
    )!
    private let url26B7124 = URL(
      string:
        "https://updates.cdn-apple.com/2026FallFCS/04f50f4e-1485-4efb-bd81-f3d743fdff4a/UniversalMac_27.2_26B7124_Restore.ipsw"
    )!
    private let url135 = URL(
      string:
        "https://updates.cdn-apple.com/2023SummerFCS/fullrestores/032-69606/D3E05CDF-E105-434C-A4A1-4E3DC7668DD0/UniversalMac_13.5_22G74_Restore.ipsw"
    )!

    func testAll68EmbeddedRadioRecipesValidateAgainstIndex() throws {
      let indexData = try RadioFirmwareRestoreImages.embeddedIndexData()
      let index = try RadioFirmwareRestoreImages.decodeIndex(indexData)
      XCTAssertEqual(index.images.count, 4)

      var validatedRecipes = 0
      for image in index.images {
        let imageURL = try XCTUnwrap(URL(string: image.url))
        XCTAssertTrue(try RadioFirmwareRestoreImages.covers(stubSource: imageURL))
        for (deviceClass, board) in image.boards.sorted(by: { $0.key < $1.key }) {
          let source = try RadioFirmwareRestoreImages.source(
            stubSource: imageURL,
            machine: deviceClass,
            board: board
          )
          XCTAssertEqual(source.build, image.build)
          XCTAssertEqual(source.board, board)
          XCTAssertEqual(
            RadioFirmwareRestoreImages.sha256Hex(source.recipeData),
            image.recipes[board]
          )
          let allowlisted = try NativeSystemWiFiFirmware.allowlistedRelativeSubpaths(
            inRecipeData: source.recipeData
          )
          XCTAssertFalse(allowlisted.isEmpty, "empty allowlist for \(image.build)-\(board)")
          for subpath in allowlisted {
            XCTAssertTrue(
              FirmwareAcquisitionManifest.isAllowlistedWiFiRelativePath(
                "installed_system_wifi/\(subpath)"
              ),
              "disallowed subpath leaked through for \(image.build)-\(board): \(subpath)"
            )
          }
          validatedRecipes += 1
        }
      }
      XCTAssertGreaterThan(validatedRecipes, 68)
      XCTAssertEqual(EmbeddedRadioFirmwareRecipes.recipes.count, 68)
    }

    func testAllowlistFiltersOutDisallowedRecipeMetadataExtensions() throws {
      let recipe = try JSONSerialization.data(
        withJSONObject: [
          "files": [
            ["name": "usr/share/firmware/wifi/C-4388__s-C2/P-hostomel.trx"],
            ["name": "usr/share/firmware/wifi/C-4388__s-C2/P-hostomel.clmb"],
            ["name": "usr/share/firmware/wifi/C-4388__s-C2/P-hostomel.plist"],
            ["name": "usr/share/firmware/wifi/C-4388__s-C2/P-hostomel.man"],
            ["name": "usr/share/firmware/wifi/C-4388__s-C2/P-hostomel.pcfb"],
            ["name": "usr/share/firmware/wifi/C-4388__s-C2/P-hostomel.cal"],
          ]
        ]
      )
      let allowed = try NativeSystemWiFiFirmware.allowlistedRelativeSubpaths(inRecipeData: recipe)
      XCTAssertEqual(
        allowed,
        [
          "C-4388__s-C2/P-hostomel.trx",
          "C-4388__s-C2/P-hostomel.clmb",
        ]
      )
    }

    func testLegacyStubsAreUncoveredAndEmptySpecialBuildsFailClosed() async throws {
      XCTAssertFalse(try RadioFirmwareRestoreImages.covers(stubSource: url135))
      let uncovered = try await NativeSystemWiFiFirmware.extractBoardWiFi(
        source: url135,
        machine: "j514s",
        board: "texa",
        scratchParent: FileManager.default.temporaryDirectory
      )
      XCTAssertNil(uncovered)

      // 26B7124 is listed with empty boards/recipes so board lookup fails closed.
      XCTAssertTrue(try RadioFirmwareRestoreImages.covers(stubSource: url26B7124))
      XCTAssertFalse(
        try RadioFirmwareRestoreImages.covers(stubSource: url26B7124, machine: "j804"))
      XCTAssertThrowsError(
        try RadioFirmwareRestoreImages.source(
          stubSource: url26B7124,
          machine: "j804",
          board: "unknown"
        )
      ) { error in
        XCTAssertEqual(
          error as? RadioFirmwareRestoreImageError,
          .boardMissingForMachine(build: "26B7124", machine: "j804ap")
        )
      }

      // Covered IPSW rejects board mismatch.
      XCTAssertThrowsError(
        try RadioFirmwareRestoreImages.source(
          stubSource: url26B123,
          machine: "j616s",
          board: "mriya"
        )
      ) { error in
        XCTAssertEqual(
          error as? RadioFirmwareRestoreImageError,
          .boardMismatch(build: "26B123", detected: "mriya", expected: "hostomel")
        )
      }

      // M4 Pro/Max completeness check.
      XCTAssertTrue(
        NativeSystemWiFiFirmware.missingWiFiOutputs(
          [], chip: "4388c2", board: "hostomel"
        ).count > 0
      )
      XCTAssertTrue(
        NativeSystemWiFiFirmware.missingWiFiOutputs(
          [
            "brcm/brcmfmac4388c2-pcie.apple,hostomel.bin",
            "brcm/brcmfmac4388c2-pcie.apple,hostomel.clm_blob",
            "brcm/brcmfmac4388c2-pcie.apple,hostomel.txt",
          ],
          chip: "4388c2",
          board: "hostomel"
        ).isEmpty
      )
      XCTAssertEqual(
        NativeSystemWiFiFirmware.admittedBoardName(Data("hostomel\0".utf8)),
        "hostomel"
      )
      XCTAssertNil(NativeSystemWiFiFirmware.admittedBoardName(Data("../bad\0".utf8)))
    }

    func testEmbeddedNeo26B123RecipeAndPinSeparation() throws {
      let data = EmbeddedNeo26B123Recipe.bytes
      XCTAssertEqual(data.count, EmbeddedNeo26B123Recipe.sizeBytes)
      XCTAssertEqual(
        RadioFirmwareRestoreImages.sha256Hex(data),
        EmbeddedNeo26B123Recipe.sha256
      )
      XCTAssertEqual(FirmwareAcquisitionManifest.authoritative26B123RadioPins.count, 13)
      XCTAssertNil(
        FirmwareAcquisitionManifest.authoritative26B123RadioPins["camera/appleh16camerad"])

      // Pin map selector refuses cross-build mixing.
      let (build26, pins26) = FirmwareAcquisitionManifest.selectNeoRadioPinMap(
        forSubpaths: Array(FirmwareAcquisitionManifest.authoritative26B123RadioPins.keys),
        default25G83Pins: FirmwareAcquisitionManifest.authoritative25G83RadioPins
      )
      XCTAssertEqual(build26, "26B123")
      XCTAssertEqual(pins26.count, 13)

      let (build25, pins25) = FirmwareAcquisitionManifest.selectNeoRadioPinMap(
        forSubpaths: Array(FirmwareAcquisitionManifest.authoritative25G83RadioPins.keys),
        default25G83Pins: FirmwareAcquisitionManifest.authoritative25G83RadioPins
      )
      XCTAssertEqual(build25, "25G83")
      XCTAssertEqual(pins25.count, 12)
      XCTAssertNil(pins26["bluetooth/MT7932B1_OS_TypeB_0.1.133.0_260128190103.bin"])
    }

    func testCoveredIPSWZeroHostWiFiReads() throws {
      let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(
        "wifi-no-host-read-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: tempDir) }

      // Point installedSystemWiFiPath at a directory containing a file that
      // would be returned if host Wi-Fi were ever read.
      let hostWiFiDir = tempDir.appendingPathComponent("host-wifi", isDirectory: true)
      let hostWiFiSubdir = hostWiFiDir.appendingPathComponent("C-4388__s-C2", isDirectory: true)
      try FileManager.default.createDirectory(at: hostWiFiSubdir, withIntermediateDirectories: true)
      try Data("host".utf8).write(to: hostWiFiSubdir.appendingPathComponent("P-host.trx"))

      let skippingReader = LiveHostFirmwareInputReader(
        storeIdentifier: "disk0",
        recoveryBaseSystemURL: tempDir.appendingPathComponent("recovery.dmg"),
        fudFirmwareDirectory: nil,
        kernelcacheURL: nil,
        preExtractedStubWiFiFiles: [],
        skipInstalledSystemWiFiRead: true,
        scratchParentDirectory: tempDir,
        installedSystemWiFiPath: hostWiFiDir.path
      )
      XCTAssertNil(try skippingReader.readInstalledSystemWiFi(maxBytes: 1_048_576))

      let stubFile = LiveCapturedFileSource(
        relativePath: "C-4388__s-C2/P-hostomel.trx",
        data: Data("stub-ipsw".utf8)
      )
      let stubReader = LiveHostFirmwareInputReader(
        storeIdentifier: "disk0",
        recoveryBaseSystemURL: tempDir.appendingPathComponent("recovery.dmg"),
        fudFirmwareDirectory: nil,
        kernelcacheURL: nil,
        preExtractedStubWiFiFiles: [stubFile],
        skipInstalledSystemWiFiRead: true,
        scratchParentDirectory: tempDir,
        installedSystemWiFiPath: hostWiFiDir.path
      )
      let tree = try XCTUnwrap(stubReader.readInstalledSystemWiFi(maxBytes: 1_048_576))
      XCTAssertTrue(tree.sourceVolumeReadOnly)
      XCTAssertEqual(tree.files, [stubFile])
      XCTAssertTrue(tree.wifiAliases.isEmpty)
    }

    func testManifestTxtRemainsStrictlyFileAndLink() {
      let valid = Data("FILE brcm/test.bin SHA256 \(String(repeating: "a", count: 64))\n".utf8)
      XCTAssertNoThrow(try FirmwareOutputContractVerifier.parseManifestTxt(valid))

      let withSource = Data(
        "SOURCE ipsw:26B123\nFILE brcm/test.bin SHA256 \(String(repeating: "a", count: 64))\n".utf8
      )
      XCTAssertThrowsError(try FirmwareOutputContractVerifier.parseManifestTxt(withSource))
    }

    func testNeo26B123RegulatoryPolicyRejectsMissingInputs() {
      XCTAssertEqual(Neo26B123RegulatoryPolicy.inputSHA256.count, 6)
      XCTAssertNotNil(Neo26B123RegulatoryPolicy.inputSHA256["IZUBA_TxPwrLimit6G_MT79x1.dat"])
      XCTAssertThrowsError(try Neo26B123RegulatoryPolicy.derive([:]))
    }

    func testStrictNeoBluetoothB1BindingRejectsCrossBuildMismatch() throws {
      let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(
        "neo-b1-bind-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: tempDir) }

      let zeroDigest = String(repeating: "a", count: 64)
      let baseNames = [
        "apple/tpmtfw-j700.bin",
        "apple/j700-aop-als-cal.bin",
        "apple/isp_1921_01XX.dat",
        "apple/isp_1922_02XX.dat",
        "apple/isp_1925_03XX.dat",
        "mediatek/mt7932/IZUBA_WIFI_MT7932_patch_mcu_1_2_hdr.bin",
        "mediatek/mt7932/IZUBA_W7932_2.bin",
        "mediatek/mt7932/ppr.bin",
        "mediatek/mt7932/oca2.bin",
        "mediatek/mt7932/wcal.bin",
        "mediatek/mt7932/config-original.bin",
        "mediatek/mt7932/policy/world-XZ.bin",
        "mediatek/mt7932/policy/US.bin",
        "mediatek/MT7932B0_OS_TypeB_0.1.44.0_241001003711.bin",
        "mediatek/MT7932_PTB_IzubaA_0.1.0.0_20251021141303.ptx",
        "mediatek/j700-mt7932-btcal.bin",
        "mediatek/j700-mt7932-bdaddr.bin",
        // Wrong build B1 for a 25G83 bundle (26B123 B1 instead of 0.1.133.0).
        "mediatek/MT7932B1_OS_TypeB_2.0.177.0_260706180356.bin",
      ]
      let entries = Dictionary(
        uniqueKeysWithValues: baseNames.map {
          ($0, NormalizedManifestEntry.file(sha256: zeroDigest))
        }
      )
      let manifest = FirmwareAcquisitionManifest(
        schemaVersion: FirmwareAcquisitionManifest.currentSchemaVersion,
        host: FirmwareHostMetadata(
          deviceClass: "j700ap",
          deviceIdentifier: "apple,j700",
          chipID: "0x8140",
          macOSVersion: "26.6.2",
          sfrVersion: "25.7.83.0.0,0",
          requiredPeripherals: [.radio],
          optionalPeripherals: []
        ),
        iscFactory: ISCFactoryCaptureSection(),
        ioregSnapshots: IORegSnapshotsCaptureSection(),
        recoveryInputs: RecoveryInputsCaptureSection(),
        ipswInputs: IPSWInputsCaptureSection(),
        installedSystemWiFi: InstalledSystemWiFiCaptureSection()
      )
      let bundle = AcquiredFirmwareBundle(
        bundleDirectoryURL: tempDir,
        manifest: manifest,
        manifestSHA256: zeroDigest,
        totalBytes: 0
      )
      let snapshot = FirmwareOutputParitySnapshot(
        manifestEntries: entries,
        tarEntries: [:],
        cpioEntries: [:],
        asmediaSHA256: nil,
        fallbackArchiveEntries: [:]
      )
      let fd = Darwin.open(tempDir.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
      defer { if fd >= 0 { Darwin.close(fd) } }
      XCTAssertThrowsError(
        try OfflineFirmwareAdapterSupport.enforcePeripheralRequirements(
          bundle: bundle,
          snapshot: snapshot,
          pinnedBundleRootFD: fd,
          expectedOwner: geteuid(),
          limits: .default
        )
      )
    }

    func testAuthoritativeSealedIPSWWiFiSelectsNon4388c2BoardAndFailsClosed() throws {
      final class SealedWiFiMockReader: LiveFirmwareInputReading, @unchecked Sendable {
        var ioregSnapshots: [IORegSnapshotKind: Data] = [:]
        var recoveryInputs = LiveRecoveryInputTree()
        var systemWiFi: LiveInstalledSystemWiFiTree?

        func readISCPartitionImage(maxBytes: UInt64) throws -> Data? { nil }
        func listFactoryDataEntries() throws -> [LiveFactoryEntryDescriptor] { [] }
        func readFactoryDataEntry(named name: String, maxBytes: UInt64) throws -> Data {
          throw PrivilegedFirmwareAcquisitionError.emptyInput(name)
        }
        func readIORegSnapshot(_ kind: IORegSnapshotKind, maxBytes: UInt64) throws -> Data? {
          ioregSnapshots[kind]
        }
        func readRecoveryInputs(maxBytes: UInt64) throws -> LiveRecoveryInputTree {
          recoveryInputs
        }
        func readIPSWInputs(maxBytes: UInt64) throws -> LiveIPSWInputTree {
          LiveIPSWInputTree()
        }
        func readInstalledSystemWiFi(maxBytes: UInt64) throws -> LiveInstalledSystemWiFiTree? {
          systemWiFi
        }
      }

      func makePrivateDir(
        _ label: String,
        under parent: URL = FileManager.default.temporaryDirectory
      ) throws -> URL {
        let dir = parent.appendingPathComponent(
          "sealed-wifi-\(label)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(
          at: dir,
          withIntermediateDirectories: true,
          attributes: [.posixPermissions: 0o700]
        )
        return dir
      }

      let root = try makePrivateDir("root")
      defer { try? FileManager.default.removeItem(at: root) }
      let stagingParent = try makePrivateDir("staging", under: root)
      let outDir = try makePrivateDir("out", under: root)
      let failOutDir = try makePrivateDir("fail-out", under: root)

      let wlanPlist = try PropertyListSerialization.data(
        fromPropertyList: [
          [
            "IORegistryEntryName": "wlan",
            "compatible": Data("wlan-pcie,bcm4387\0".utf8),
            "vendor-id": Data([0xE4, 0x14, 0x00, 0x00]),
            "module-instance": Data("texa\0".utf8),
          ]
        ],
        format: .xml,
        options: 0
      )
      let host = FirmwareHostMetadata(
        deviceClass: "j514sap",
        deviceIdentifier: "apple,j514s",
        chipID: "0x6030",
        macOSVersion: "27.2",
        sfrVersion: "26.2.123.0.0,0",
        requiredPeripherals: [.wifi]
      )

      // 1. Authoritative sealed IPSW Wi-Fi (recoveryWiFiDir == nil) selects non-4388c2 board `texa`.
      let okReader = SealedWiFiMockReader()
      okReader.ioregSnapshots[.wlan] = wlanPlist
      okReader.systemWiFi = LiveInstalledSystemWiFiTree(
        sourceVolumeReadOnly: true,
        files: [
          LiveCapturedFileSource(
            relativePath: "C-4387__s-C1/texa.trx",
            data: Data("texa-trx".utf8)
          ),
          LiveCapturedFileSource(
            relativePath: "C-4387__s-C1/texa.clmb",
            data: Data("texa-clmb".utf8)
          ),
          LiveCapturedFileSource(
            relativePath: "C-4387__s-C1/P-texa_M-SPPR.txt",
            data: Data("nvram=texa\n".utf8)
          ),
        ]
      )
      let okBundle = try PrivilegedFirmwareAcquisition().acquire(
        request: FirmwareAcquisitionRequest.standard(for: host),
        reader: okReader,
        stagingParentDirectory: stagingParent
      )
      XCTAssertTrue(okBundle.manifest.recoveryInputs.wifiFiles.isEmpty)
      let parsed = try SwiftOfflineFirmwareParserAdapter().parse(
        bundle: okBundle,
        outputDirectory: outDir
      )
      XCTAssertEqual(parsed.selectedWiFiFromSystem, true)
      XCTAssertNotNil(
        parsed.paritySnapshot.manifestEntries["brcm/brcmfmac4387c1-pcie.apple,texa.bin"]
      )
      XCTAssertNotNil(
        parsed.paritySnapshot.manifestEntries["brcm/brcmfmac4387c1-pcie.apple,texa.clm_blob"]
      )
      XCTAssertNotNil(
        parsed.paritySnapshot.manifestEntries["brcm/brcmfmac4387c1-pcie.apple,texa.txt"]
      )
      // vendorfw/manifest.txt stays strictly FILE/LINK with no SOURCE header.
      let manifestData = try Data(
        contentsOf: parsed.outputDirectoryURL.appendingPathComponent(
          parsed.manifestTxt.relativePath
        )
      )
      let manifestText = String(decoding: manifestData, as: UTF8.self)
      XCTAssertFalse(manifestText.contains("SOURCE "))
      XCTAssertNoThrow(try FirmwareOutputContractVerifier.parseManifestTxt(manifestData))

      // 2. Missing board firmware in authoritative sealed IPSW Wi-Fi fails closed (not a warning).
      let failReader = SealedWiFiMockReader()
      failReader.ioregSnapshots[.wlan] = wlanPlist
      failReader.systemWiFi = LiveInstalledSystemWiFiTree(
        sourceVolumeReadOnly: true,
        files: [
          LiveCapturedFileSource(
            relativePath: "C-4387__s-C1/other.trx",
            data: Data("other-trx".utf8)
          ),
          LiveCapturedFileSource(
            relativePath: "C-4387__s-C1/P-other_M-SPPR.txt",
            data: Data("nvram=other\n".utf8)
          ),
        ]
      )
      let failBundle = try PrivilegedFirmwareAcquisition().acquire(
        request: FirmwareAcquisitionRequest.standard(for: host),
        reader: failReader,
        stagingParentDirectory: stagingParent
      )
      XCTAssertThrowsError(
        try SwiftOfflineFirmwareParserAdapter().parse(
          bundle: failBundle,
          outputDirectory: failOutDir
        )
      ) { error in
        XCTAssertTrue("\(error)".contains("Sealed IPSW Wi-Fi firmware"), "unexpected: \(error)")
      }

      // 3. Nil Broadcom board (empty wlan_plist) with authoritative sealed IPSW Wi-Fi
      //    fails closed even when requiredPeripherals is empty (production Broadcom metadata).
      let emptyBoardOutDir = try makePrivateDir("empty-board-out", under: root)
      let optionalHost = FirmwareHostMetadata(
        deviceClass: "j514sap",
        deviceIdentifier: "apple,j514s",
        chipID: "0x6030",
        macOSVersion: "27.2",
        sfrVersion: "26.2.123.0.0,0",
        requiredPeripherals: []
      )
      let nilBoardReader = SealedWiFiMockReader()
      nilBoardReader.ioregSnapshots[.wlan] = try PropertyListSerialization.data(
        fromPropertyList: [["IORegistryEntryName": "wlan"]],
        format: .xml,
        options: 0
      )
      nilBoardReader.systemWiFi = okReader.systemWiFi
      let nilBoardBundle = try PrivilegedFirmwareAcquisition().acquire(
        request: FirmwareAcquisitionRequest.standard(for: optionalHost),
        reader: nilBoardReader,
        stagingParentDirectory: stagingParent
      )
      XCTAssertThrowsError(
        try SwiftOfflineFirmwareParserAdapter().parse(
          bundle: nilBoardBundle,
          outputDirectory: emptyBoardOutDir
        )
      ) { error in
        XCTAssertTrue(
          "\(error)".contains("requires a valid Broadcom board"),
          "unexpected: \(error)"
        )
      }

      // 4. M4 Pro/Max vendor-qualified NVRAM filenames (WLMT-a / WLMT-u) with distinct
      //    payloads satisfy completeness validation (matching test_omarchy_wifi.py).
      let m4Paths: Set<String> = [
        "brcm/brcmfmac4388c2-pcie.apple,hostomel.bin",
        "brcm/brcmfmac4388c2-pcie.apple,hostomel.clm_blob",
        "brcm/brcmfmac4388c2-pcie.apple,hostomel-WLMT-a.txt",
        "brcm/brcmfmac4388c2-pcie.apple,hostomel-WLMT-u.txt",
      ]
      XCTAssertTrue(
        NativeSystemWiFiFirmware.missingWiFiOutputs(
          m4Paths, chip: "4388c2", board: "hostomel"
        ).isEmpty
      )
      let m4OutDir = try makePrivateDir("m4-out", under: root)
      let m4WlanPlist = try PropertyListSerialization.data(
        fromPropertyList: [
          [
            "IORegistryEntryName": "wlan",
            "compatible": Data("wlan-pcie,bcm4388\0".utf8),
            "vendor-id": Data([0xE4, 0x14, 0x00, 0x00]),
            "module-instance": Data("hostomel\0".utf8),
          ]
        ],
        format: .xml,
        options: 0
      )
      let m4Host = FirmwareHostMetadata(
        deviceClass: "j616sap",
        deviceIdentifier: "apple,j616s",
        chipID: "0x6040",
        macOSVersion: "27.2",
        sfrVersion: "26.2.123.0.0,0",
        requiredPeripherals: []
      )
      let m4Reader = SealedWiFiMockReader()
      m4Reader.ioregSnapshots[.wlan] = m4WlanPlist
      m4Reader.recoveryInputs = LiveRecoveryInputTree(
        bluetoothFiles: [
          LiveCapturedFileSource(
            relativePath: "bcm4388c2_PCIE_hostomel_USI.bin",
            data: Data("bt-bin-hostomel".utf8)
          ),
          LiveCapturedFileSource(
            relativePath: "bcm4388c2_PCIE_hostomel_USI.ptb",
            data: Data("bt-ptb-hostomel".utf8)
          ),
        ]
      )
      m4Reader.systemWiFi = LiveInstalledSystemWiFiTree(
        sourceVolumeReadOnly: true,
        files: [
          LiveCapturedFileSource(
            relativePath: "C-4388__s-C2/hostomel.trx",
            data: Data("hostomel-trx".utf8)
          ),
          LiveCapturedFileSource(
            relativePath: "C-4388__s-C2/hostomel.clmb",
            data: Data("hostomel-clmb".utf8)
          ),
          LiveCapturedFileSource(
            relativePath: "C-4388__s-C2/P-hostomel_M-WLMT_V-a.txt",
            data: Data("vendor=a\n".utf8)
          ),
          LiveCapturedFileSource(
            relativePath: "C-4388__s-C2/P-hostomel_M-WLMT_V-u.txt",
            data: Data("vendor=u\n".utf8)
          ),
        ]
      )
      let m4Bundle = try PrivilegedFirmwareAcquisition().acquire(
        request: FirmwareAcquisitionRequest.standard(for: m4Host),
        reader: m4Reader,
        stagingParentDirectory: stagingParent
      )
      let m4Parsed = try SwiftOfflineFirmwareParserAdapter().parse(
        bundle: m4Bundle,
        outputDirectory: m4OutDir
      )
      XCTAssertEqual(m4Parsed.selectedWiFiFromSystem, true)
      XCTAssertNotNil(
        m4Parsed.paritySnapshot.manifestEntries[
          "brcm/brcmfmac4388c2-pcie.apple,hostomel-WLMT-a.txt"]
      )
      XCTAssertNotNil(
        m4Parsed.paritySnapshot.manifestEntries[
          "brcm/brcmfmac4388c2-pcie.apple,hostomel-WLMT-u.txt"]
      )
      // Verify distinct vendor payloads keep distinct digests.
      XCTAssertNotEqual(
        m4Parsed.paritySnapshot.manifestEntries[
          "brcm/brcmfmac4388c2-pcie.apple,hostomel-WLMT-a.txt"],
        m4Parsed.paritySnapshot.manifestEntries[
          "brcm/brcmfmac4388c2-pcie.apple,hostomel-WLMT-u.txt"]
      )
    }

    func testNeo26B123DeadlineExpiryWarnsWhileCallerCancellationPropagates() async throws {
      struct TimeoutDecryptor: StubImageDecrypting {
        let cancelCurrentTask: Bool

        func decryptAEAImage(input: URL, expectedSHA256: String, output: URL) async throws {
          throw CancellationError()
        }

        func extractFirmwareRanges(
          recipePath: URL,
          expectedSHA256: String,
          outputDirectory: URL
        ) async throws {
          if cancelCurrentTask {
            try await Task.sleep(nanoseconds: 5_000_000_000)
          }
          // Simulates RestoreImageCore.withDeadline throwing CancellationError
          // even while the calling task has NOT been cancelled.
          throw CancellationError()
        }

        func verifyStage1(input: URL, expectedSHA256: String, expectedSizeBytes: Int) throws {}
      }

      let scratch = FileManager.default.temporaryDirectory.appendingPathComponent(
        "neo-cancel-test-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(
        at: scratch, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      defer { try? FileManager.default.removeItem(at: scratch) }

      // 1. Active caller task + deadline CancellationError -> optional warning, no abort.
      let timeoutResult = try await LiveHostFirmwareInputReader.prepareNeo26B123RadioInputs(
        scratchParent: scratch,
        radioRequired: false,
        decryptor: TimeoutDecryptor(cancelCurrentTask: false)
      )
      XCTAssertTrue(timeoutResult.files.isEmpty)
      XCTAssertEqual(timeoutResult.warnings.count, 1)
      XCTAssertTrue(timeoutResult.warnings[0].contains("timed out"))

      // 2. Genuine caller cancellation -> propagates CancellationError even when optional.
      let task = Task {
        try await LiveHostFirmwareInputReader.prepareNeo26B123RadioInputs(
          scratchParent: scratch,
          radioRequired: false,
          decryptor: TimeoutDecryptor(cancelCurrentTask: true)
        )
      }
      task.cancel()
      do {
        _ = try await task.value
        XCTFail("expected CancellationError when caller task is cancelled")
      } catch is CancellationError {
        // Expected.
      }
    }
  }
#endif
