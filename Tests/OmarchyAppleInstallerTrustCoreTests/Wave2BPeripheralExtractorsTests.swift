#if os(macOS)
  import CryptoKit
  import Foundation
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  final class Wave2BPeripheralExtractorsTests: XCTestCase {
    // MARK: - Minimal DER Helpers

    private func derLength(_ count: Int) -> Data {
      if count < 128 { return Data([UInt8(count)]) }
      var value = count
      var bytes = [UInt8]()
      while value > 0 {
        bytes.insert(UInt8(value & 0xFF), at: 0)
        value >>= 8
      }
      return Data([0x80 | UInt8(bytes.count)]) + Data(bytes)
    }

    private func derTLV(_ tag: UInt8, _ content: Data) -> Data {
      Data([tag]) + derLength(content.count) + content
    }

    private func derIA5(_ text: String) -> Data {
      derTLV(0x16, Data(text.utf8))
    }

    private func derOctet(_ bytes: Data) -> Data {
      derTLV(0x04, bytes)
    }

    private func derSeq(_ items: [Data]) -> Data {
      derTLV(0x30, items.reduce(Data(), +))
    }

    private func derSet(_ items: [Data]) -> Data {
      derTLV(0x31, items.reduce(Data(), +))
    }

    private func derInt(_ bytes: Data) -> Data {
      derTLV(0x02, bytes)
    }

    private func makeIM4P(type: String, payload: Data, description: String = "test") -> Data {
      derSeq([derIA5("IM4P"), derIA5(type), derIA5(description), derOctet(payload)])
    }

    private func makeIMG4(type: String, payload: Data) -> Data {
      derSeq([derIA5("IMG4"), makeIM4P(type: type, payload: payload)])
    }

    private func makeCombIMG4(type: String, payload: Data) -> Data {
      let inner = makeIMG4(type: type, payload: payload)
      return derSeq([derIA5("comb"), derSeq([derIA5("fdrd"), derOctet(inner)])])
    }

    private func makeIM4M() -> Data {
      derSeq([derIA5("IM4M"), derInt(Data([0x00])), derSet([])])
    }

    private func makeFourCCField(tag: String, value: Data) -> Data {
      let le = Data(tag.utf8.reversed())
      return derSeq([derInt(le), derIA5(tag), derOctet(value)])
    }

    private func makeGpCDRecord(entries: [(String, Data)]) -> Data {
      let setItems = entries.map { makeFourCCField(tag: $0.0, value: $0.1) }
      // High-tag private constructed wrapper (0xBF 0x81 0x01) around SET.
      let innerSet = derSet(setItems)
      let priv = Data([0xBF, 0x81, 0x01]) + derLength(innerSet.count) + innerSet
      let body = derSeq([derInt(Data([0x01])), derInt(Data([0x00])), priv])
      return makeIMG4(type: "GpCD", payload: body)
    }

    // MARK: - Embedded Recipe Bundles

    func testEmbeddedDisplayCalibrationIndexAndAllRecipesValidate() throws {
      let indexBytes = try DisplayCalibrationRestoreImages.embeddedIndex()
      let index = try DisplayCalibrationRestoreImages.decodeIndex(indexBytes)
      XCTAssertFalse(index.images.isEmpty)
      var totalRecipes = 0
      for image in index.images {
        let url = try XCTUnwrap(URL(string: image.url))
        for (deviceClass, target) in image.boards {
          let machine = String(deviceClass.dropLast(2))
          XCTAssertTrue(
            try DisplayCalibrationRestoreImages.covers(stubSource: url, machine: machine))
          let resolved = try DisplayCalibrationRestoreImages.source(
            stubSource: url, machine: machine)
          XCTAssertEqual(resolved.target, target)
          XCTAssertFalse(resolved.outputPaths.isEmpty)
        }
        totalRecipes += image.recipes.count
      }
      XCTAssertEqual(totalRecipes, 56)
      // Headless desktop or uncovered URL returns false.
      XCTAssertFalse(
        try DisplayCalibrationRestoreImages.covers(
          stubSource: URL(string: "https://updates.cdn-apple.com/does-not-exist.ipsw")!,
          machine: "j616s"
        )
      )
    }

    func testEmbeddedISPANEIndexAndAllRecipesValidate() throws {
      let indexBytes = try ISPANERestoreImages.embeddedIndex()
      let index = try ISPANERestoreImages.decodeIndex(indexBytes)
      XCTAssertFalse(index.images.isEmpty)
      var totalRecipes = 0
      for image in index.images {
        let url = try XCTUnwrap(URL(string: image.url))
        for (deviceClass, board) in image.boards {
          let machine = String(deviceClass.dropLast(2))
          XCTAssertEqual(machine, board)
          XCTAssertTrue(try ISPANERestoreImages.covers(stubSource: url, machine: machine))
          let resolved = try ISPANERestoreImages.source(stubSource: url, machine: machine)
          XCTAssertEqual(resolved.packageName, "apple/ispane-\(board).afpp")
        }
        totalRecipes += image.recipes.count
      }
      XCTAssertEqual(totalRecipes, 94)
      XCTAssertFalse(
        try ISPANERestoreImages.covers(
          stubSource: URL(string: "https://updates.cdn-apple.com/does-not-exist.ipsw")!,
          machine: "j616s"
        )
      )
    }

    // MARK: - M3/M4 Bluetooth Calibration

    func testBluetoothCalibrationExtractionAndRejections() {
      let blob = Data("BLOB".utf8) + Data(repeating: 0xAB, count: 24)
      let bwcl = makeIMG4(
        type: "BWCl", payload: derSet([makeFourCCField(tag: "BTBF", value: blob)]))
      let extracted = NativeBluetoothCalibrationInputs.files(factory: ["BWCl-123": bwcl])
      XCTAssertEqual(extracted[NativeBluetoothCalibrationInputs.name], blob)

      // Ambiguous BWCl records yield empty.
      XCTAssertTrue(
        NativeBluetoothCalibrationInputs.files(factory: ["BWCl-1": bwcl, "BWCl-2": bwcl]).isEmpty
      )
      // Wrong magic or short blob yields empty.
      let badBlob = Data("NOPE".utf8) + Data(repeating: 0x01, count: 24)
      let badBWCl = makeIMG4(
        type: "BWCl", payload: derSet([makeFourCCField(tag: "BTBF", value: badBlob)]))
      XCTAssertTrue(NativeBluetoothCalibrationInputs.files(factory: ["BWCl-123": badBWCl]).isEmpty)
      // Missing yields empty.
      XCTAssertTrue(NativeBluetoothCalibrationInputs.files(factory: [:]).isEmpty)
    }

    // MARK: - Display Calibration

    func testDisplayCalibrationADCLDCfgAndVendorExtraction() throws {
      let lcda = Data("LCDA".utf8) + Data(repeating: 0x11, count: 16)
      let adclIMG4 = makeIMG4(type: "ADCL", payload: lcda)
      let adclComb = makeCombIMG4(type: "ADCL", payload: lcda)
      XCTAssertEqual(try DisplayCalibrationFirmware.extractADCL(adclIMG4), lcda)
      XCTAssertEqual(try DisplayCalibrationFirmware.extractADCL(adclComb), lcda)
      XCTAssertThrowsError(
        try DisplayCalibrationFirmware.extractADCL(
          makeIMG4(type: "ADCL", payload: Data("NOPE0123456789".utf8))
        )
      )

      let dcfgPayload = derSeq([derInt(Data([0x01]))])
      XCTAssertEqual(
        try DisplayCalibrationFirmware.extractDCfg(makeIMG4(type: "dCfg", payload: dcfgPayload)),
        dcfgPayload
      )
      XCTAssertThrowsError(
        try DisplayCalibrationFirmware.extractDCfg(
          makeIMG4(type: "dCfg", payload: Data([0x04, 0x01, 0x00]))
        )
      )
      // Trailing bytes after a DER sequence must be rejected.
      XCTAssertThrowsError(
        try DisplayCalibrationFirmware.extractDCfg(
          makeIMG4(type: "dCfg", payload: dcfgPayload + Data([0x00]))
        )
      )

      let dvenIM4P = makeIM4P(type: "dven", payload: lcda)
      XCTAssertEqual(try DisplayCalibrationFirmware.extractVendorCalibration(dvenIM4P), lcda)
      XCTAssertThrowsError(
        try DisplayCalibrationFirmware.extractVendorCalibration(
          makeIM4P(type: "dven", payload: Data("BAD!".utf8))
        )
      )
      XCTAssertFalse(NativeDisplayCalibrationInputs.isAllowedFileName("dven.bin"))
      XCTAssertFalse(NativeDisplayCalibrationInputs.isAllowedFileName("foo.im4p"))
      XCTAssertFalse(NativeDisplayCalibrationInputs.isAllowedFileName(".hidden"))
      XCTAssertTrue(NativeDisplayCalibrationInputs.isAllowedFileName("238-od.bin"))
    }

    // MARK: - ProRes Init Rows

    func testProResProfilesAndStandaloneM5MaxTable() throws {
      XCTAssertEqual(
        ProResInitFirmware.chipIDs,
        [0x6031, 0x6032, 0x6040, 0x6041, 0x6050, 0x8132, 0x8142, 0x8152]
      )
      XCTAssertEqual(
        ProResInitFirmware.name(forChipID: 0x6050, standalone: false),
        "apple/prores-t6050-init.bin"
      )
      XCTAssertEqual(
        ProResInitFirmware.name(forChipID: 0x6050, standalone: true),
        "apple/prores-t6050-standalone-init.bin"
      )
      XCTAssertEqual(
        ProResInitFirmware.name(forChipID: 0x6041, standalone: true),
        "apple/prores-t6041-standalone-init.bin"
      )
      XCTAssertNil(ProResInitFirmware.name(forChipID: 0x8152, standalone: true))
      XCTAssertThrowsError(
        try ProResInitFirmware.extract(from: Data("not-a-kernel".utf8), chipID: 0x6050)
      )
      // Verify fig() parses and preserves width so non-32-bit rows are rejected.
      let parsedFig = try XCTUnwrap(ProResInitFirmware.fig("_fig_0010_32_ff_aa_null"))
      XCTAssertEqual(parsedFig.width, 32)
      let wideFig = try XCTUnwrap(ProResInitFirmware.fig("_fig_0010_64_ff_aa_null"))
      XCTAssertEqual(wideFig.width, 64)
      // Conflicting width aliases at the same address are marked ambiguous regardless of order.
      var machoHeader = [UInt8](repeating: 0, count: 32)
      machoHeader[0] = 0xCF
      machoHeader[1] = 0xFA
      machoHeader[2] = 0xED
      machoHeader[3] = 0xFE
      var img64Then32 = try ProResInitFirmware.Image(machoHeader)
      img64Then32.symbols = [
        .init(name: "_fig_0010_64_ff_aa_null", value: 0x1000, section: 1),
        .init(name: "_fig_0010_32_ff_aa_null", value: 0x1000, section: 1),
      ]
      XCTAssertNil(img64Then32.figs()[0x1000])
      var img32Then64 = try ProResInitFirmware.Image(machoHeader)
      img32Then64.symbols = [
        .init(name: "_fig_0010_32_ff_aa_null", value: 0x1000, section: 1),
        .init(name: "_fig_0010_64_ff_aa_null", value: 0x1000, section: 1),
      ]
      XCTAssertNil(img32Then64.figs()[0x1000])

      // IMG4-wrapped kernelcache with no AppleProResHW must decode via IMG4PayloadExtractor
      // without emitting a prores_init_skipped warning.
      let tempRoot = FileManager.default.temporaryDirectory
        .appendingPathComponent("wave2b-prores-img4-\(UUID().uuidString)", isDirectory: true)
      let stagingParent = tempRoot.appendingPathComponent("staging", isDirectory: true)
      let outputDir = tempRoot.appendingPathComponent("output", isDirectory: true)
      try FileManager.default.createDirectory(
        at: stagingParent, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700]
      )
      try FileManager.default.createDirectory(
        at: outputDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      defer { try? FileManager.default.removeItem(at: tempRoot) }

      struct KernelStubReader: LiveFirmwareInputReading {
        let kc: Data
        let ftab: Data
        let ticket: Data
        func readISCPartitionImage(maxBytes: UInt64) throws -> Data? { nil }
        func listFactoryDataEntries() throws -> [LiveFactoryEntryDescriptor] { [] }
        func readFactoryDataEntry(named name: String, maxBytes: UInt64) throws -> Data {
          throw POSIXError(.ENOENT)
        }
        func readIORegSnapshot(_ kind: IORegSnapshotKind, maxBytes: UInt64) throws -> Data? { nil }
        func readRecoveryInputs(maxBytes: UInt64) throws -> LiveRecoveryInputTree {
          LiveRecoveryInputTree()
        }
        func readIPSWInputs(maxBytes: UInt64) throws -> LiveIPSWInputTree {
          LiveIPSWInputTree(
            kernelcache: LiveCapturedFileSource(
              relativePath: "kernelcache.release.t6050", data: kc),
            centauriFiles: [
              LiveCapturedFileSource(relativePath: "ftab.bin", data: ftab),
              LiveCapturedFileSource(relativePath: "centauri.j716cap.im4m", data: ticket),
            ]
          )
        }
        func readInstalledSystemWiFi(maxBytes: UInt64) throws -> LiveInstalledSystemWiFiTree? {
          nil
        }
      }

      var ftab = Data(repeating: 0x00, count: 0x40)
      ftab.replaceSubrange(0x20..<0x28, with: Data("rkosftab".utf8))
      let kcIMG4 = makeIMG4(type: "krnl", payload: Data(machoHeader))
      let host = FirmwareHostMetadata(
        deviceClass: "j716cap",
        deviceIdentifier: "apple,j716c",
        chipID: "0x6050",
        macOSVersion: "27.2",
        sfrVersion: "26.2.123.0.0,0",
        requiredPeripherals: []
      )
      let acquired = try PrivilegedFirmwareAcquisition(expectedOwner: geteuid()).acquire(
        request: FirmwareAcquisitionRequest(
          host: host,
          collectHmCARecords: false,
          requestedIORegSnapshots: [],
          collectInstalledSystemWiFi: false
        ),
        reader: KernelStubReader(kc: kcIMG4, ftab: ftab, ticket: makeIM4M()),
        stagingParentDirectory: stagingParent
      )
      let parsed = try SwiftOfflineFirmwareParserAdapter(expectedOwner: geteuid()).parse(
        bundle: acquired,
        outputDirectory: outputDir
      )
      XCTAssertFalse(parsed.warnings.contains { $0.code == "prores_init_skipped" })
    }

    // MARK: - Apple N1 Centauri + Adapter Integration

    func testCentauriPersonalizationAndOfflineParserIntegration() throws {
      XCTAssertEqual(
        CentauriFirmware.firmwareName(machine: "j873g"), "apple/centauri/j873-ftab.bin")
      XCTAssertEqual(
        CentauriFirmware.firmwareName(machine: "j716s"), "apple/centauri/j716s-ftab.bin")

      var ftab = Data(repeating: 0x00, count: 0x40)
      ftab.replaceSubrange(0x20..<0x28, with: Data("rkosftab".utf8))
      let ticket = makeIM4M()
      let personalized = try CentauriFirmware.personalize(image: ftab, ticket: ticket)
      XCTAssertEqual(personalized.count, ftab.count + ticket.count)
      XCTAssertEqual(try personalized.wave2Little(0x10, 4), ftab.count)
      XCTAssertEqual(try personalized.wave2Little(0x14, 4), ticket.count)
      XCTAssertEqual(personalized.suffix(ticket.count), ticket)

      // Reject double-personalization and bad magic.
      XCTAssertThrowsError(try CentauriFirmware.personalize(image: personalized, ticket: ticket))
      XCTAssertThrowsError(
        try CentauriFirmware.personalize(image: Data(repeating: 0x00, count: 0x40), ticket: ticket)
      )
      XCTAssertThrowsError(
        try CentauriFirmware.personalize(image: ftab, ticket: ticket + Data([0x00]))
      )

      // End-to-end acquisition + offline parse on an N1 host with no wlan_plist.
      let tempRoot = FileManager.default.temporaryDirectory
        .appendingPathComponent("wave2b-centauri-\(UUID().uuidString)", isDirectory: true)
      let stagingParent = tempRoot.appendingPathComponent("staging", isDirectory: true)
      let outputDir = tempRoot.appendingPathComponent("output", isDirectory: true)
      try FileManager.default.createDirectory(
        at: stagingParent, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700]
      )
      try FileManager.default.createDirectory(
        at: outputDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      defer { try? FileManager.default.removeItem(at: tempRoot) }

      struct CentauriStubReader: LiveFirmwareInputReading {
        let ftab: Data
        let ticket: Data
        var systemWiFi: LiveInstalledSystemWiFiTree? = nil
        func readISCPartitionImage(maxBytes: UInt64) throws -> Data? { nil }
        func listFactoryDataEntries() throws -> [LiveFactoryEntryDescriptor] { [] }
        func readFactoryDataEntry(named name: String, maxBytes: UInt64) throws -> Data {
          throw POSIXError(.ENOENT)
        }
        func readIORegSnapshot(_ kind: IORegSnapshotKind, maxBytes: UInt64) throws -> Data? { nil }
        func readRecoveryInputs(maxBytes: UInt64) throws -> LiveRecoveryInputTree {
          LiveRecoveryInputTree()
        }
        func readIPSWInputs(maxBytes: UInt64) throws -> LiveIPSWInputTree {
          LiveIPSWInputTree(
            centauriFiles: [
              LiveCapturedFileSource(relativePath: "ftab.bin", data: ftab),
              LiveCapturedFileSource(relativePath: "centauri.j873gap.im4m", data: ticket),
            ]
          )
        }
        func readInstalledSystemWiFi(maxBytes: UInt64) throws -> LiveInstalledSystemWiFiTree? {
          systemWiFi
        }
      }

      let host = FirmwareHostMetadata(
        deviceClass: "j873gap",
        deviceIdentifier: "apple,j873g",
        chipID: "0x8152",
        macOSVersion: "27.2",
        sfrVersion: "26.2.123.0.0,0",
        requiredPeripherals: []
      )
      let acquired = try PrivilegedFirmwareAcquisition(expectedOwner: geteuid()).acquire(
        request: FirmwareAcquisitionRequest(
          host: host,
          collectHmCARecords: false,
          requestedIORegSnapshots: [],
          collectInstalledSystemWiFi: false
        ),
        reader: CentauriStubReader(ftab: ftab, ticket: ticket),
        stagingParentDirectory: stagingParent
      )
      XCTAssertTrue(acquired.manifest.hasWave2SwiftOnlySections)
      let parsed = try SwiftOfflineFirmwareParserAdapter(expectedOwner: geteuid()).parse(
        bundle: acquired,
        outputDirectory: outputDir
      )
      XCTAssertNotNil(parsed.paritySnapshot.manifestEntries["apple/centauri/j873-ftab.bin"])
      XCTAssertNotNil(parsed.paritySnapshot.fallbackArchiveEntries["centauri/j873g/ftab.bin"])

      // Successful Centauri with populated read-only system Wi-Fi still succeeds without wlan_plist.
      let sysStaging = tempRoot.appendingPathComponent("sys-staging", isDirectory: true)
      let sysOutput = tempRoot.appendingPathComponent("sys-output", isDirectory: true)
      try FileManager.default.createDirectory(
        at: sysStaging, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      try FileManager.default.createDirectory(
        at: sysOutput, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      let sysAcquired = try PrivilegedFirmwareAcquisition(expectedOwner: geteuid()).acquire(
        request: FirmwareAcquisitionRequest(
          host: host,
          collectHmCARecords: false,
          requestedIORegSnapshots: [],
          collectInstalledSystemWiFi: true
        ),
        reader: CentauriStubReader(
          ftab: ftab,
          ticket: ticket,
          systemWiFi: LiveInstalledSystemWiFiTree(
            sourceVolumeReadOnly: true,
            files: [
              LiveCapturedFileSource(
                relativePath: "C-4388__s-C2/P-mock.trx",
                data: Data("SYSWIFI".utf8)
              )
            ],
            wifiAliases: [:]
          )
        ),
        stagingParentDirectory: sysStaging
      )
      let sysParsed = try SwiftOfflineFirmwareParserAdapter(expectedOwner: geteuid()).parse(
        bundle: sysAcquired,
        outputDirectory: sysOutput
      )
      XCTAssertNotNil(sysParsed.paritySnapshot.manifestEntries["apple/centauri/j873-ftab.bin"])

      // Failed Centauri personalization still fails closed when wlan_plist is missing.
      let badStaging = tempRoot.appendingPathComponent("bad-staging", isDirectory: true)
      let badOutput = tempRoot.appendingPathComponent("bad-output", isDirectory: true)
      try FileManager.default.createDirectory(
        at: badStaging, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      try FileManager.default.createDirectory(
        at: badOutput, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      let badAcquired = try PrivilegedFirmwareAcquisition(expectedOwner: geteuid()).acquire(
        request: FirmwareAcquisitionRequest(
          host: host,
          collectHmCARecords: false,
          requestedIORegSnapshots: [],
          collectInstalledSystemWiFi: false
        ),
        reader: CentauriStubReader(ftab: Data(repeating: 0x00, count: 0x40), ticket: ticket),
        stagingParentDirectory: badStaging
      )
      XCTAssertThrowsError(
        try SwiftOfflineFirmwareParserAdapter(expectedOwner: geteuid()).parse(
          bundle: badAcquired,
          outputDirectory: badOutput
        )
      )

      // Adapter A explicitly refuses Wave 2 Swift-only bundles instead of worker error.
      let pyOutput = tempRoot.appendingPathComponent("py-output", isDirectory: true)
      try FileManager.default.createDirectory(
        at: pyOutput, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      let adapterA = PythonOfflineFirmwareParserAdapter(
        pythonExecutableURL: URL(fileURLWithPath: "/usr/bin/python3"),
        workerModuleSearchPaths: [tempRoot]
      )
      do {
        _ = try adapterA.parse(bundle: acquired, outputDirectory: pyOutput)
        XCTFail("expected Adapter A to refuse Wave 2 Swift-only sections")
      } catch OfflineFirmwareParserError.invalidPythonConfiguration(let msg) {
        XCTAssertTrue(msg.contains("SwiftOfflineFirmwareParserAdapter"))
      }
    }

    // MARK: - Kiwi Touchscreen Firmware

    func testKiwiConversionWithGpCDCalibrationAndRejections() throws {
      let xml = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
          <key>Main</key>
          <array>
            <dict>
              <key>Type</key><string>Property</string>
              <key>Address</key><integer>1</integer>
              <key>Tag</key><string>CAL1</string>
              <key>MaxSize</key><integer>8</integer>
              <key>Payload</key><data>AAAA</data>
            </dict>
            <dict>
              <key>Type</key><string>Config</string>
              <key>Config</key>
              <dict>
                <key>Interface Config</key>
                <array>
                  <dict>
                    <key>bInterfaceNumber</key><integer>0</integer>
                  </dict>
                </array>
              </dict>
            </dict>
          </array>
          <key>Factory-Test</key>
          <array/>
        </dict>
        </plist>
        """
      let im4p = makeIM4P(type: "tasf", payload: Data(xml.utf8))
      let unitData = Data([1, 2, 3, 4])
      let gpcd = makeGpCDRecord(entries: [("CAL1", unitData)])
      let result = try KiwiFirmware.convert(im4p, machine: "j716s", factory: ["GpCD-1": gpcd])
      let bin = try XCTUnwrap(result.files["apple/tpkiwifw-j716s.bin"])
      XCTAssertEqual(bin.prefix(4), Data("HIDF".utf8))
      XCTAssertEqual(try bin.wave2Little(4, 4), 1)
      XCTAssertEqual(try bin.wave2Little(8, 4), 32)
      XCTAssertEqual(result.unitTags, ["CAL1"])
      XCTAssertTrue(result.defaultTags.isEmpty)

      // Duplicate GpCD records fail closed.
      XCTAssertThrowsError(
        try KiwiFirmware.convert(im4p, machine: "j716s", factory: ["GpCD-1": gpcd, "GpCD-2": gpcd])
      )
      // Invalid machine name fails closed.
      XCTAssertThrowsError(try KiwiFirmware.convert(im4p, machine: "../bad", factory: [:]))
      // Inverted MinValue > MaxValue returns false instead of trapping.
      let inverted: Wave2OrderedPlist = .dictionary([
        .init(key: "MaxSize", value: .integer(16)),
        .init(
          key: "Validation",
          value: .dictionary([
            .init(key: "Address", value: .integer(0)),
            .init(key: "Size", value: .integer(1)),
            .init(key: "MinValue", value: .integer(10)),
            .init(key: "MaxValue", value: .integer(5)),
          ])
        ),
      ])
      XCTAssertFalse(KiwiFirmware.valid(Data([7]), for: inverted))
      // Exact 64 MiB boundary: final integer header must not overflow the budget.
      // array header (1) + pad (2) + bytes header (5) + payload (64 MiB - 8) = 64 MiB exact.
      let almostFull = Data(count: (64 << 20) - 8)
      XCTAssertThrowsError(
        try KiwiFirmware.serialize(.array([.bytes(almostFull), .integer(0)]))
      )
    }

    // MARK: - Live Extraction Cancellation & Timeout Handling

    func testDisplayCalibrationAndISPANECancellationAndTimeout() async throws {
      let tempRoot = FileManager.default.temporaryDirectory
        .appendingPathComponent("wave2b-live-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(
        at: tempRoot, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      defer { try? FileManager.default.removeItem(at: tempRoot) }

      struct ScriptedDecryptor: StubImageDecrypting {
        let throwCancel: Bool
        func decryptAEAImage(input: URL, expectedSHA256: String, output: URL) async throws {}
        func verifyStage1(input: URL, expectedSHA256: String, expectedSizeBytes: Int) throws {}
        func extractFirmwareRanges(
          recipePath: URL, expectedSHA256: String, outputDirectory: URL
        ) async throws {
          if throwCancel {
            throw CancellationError()
          }
          throw AppleStubBuilderError.aeaDecryptionFailed("range extraction timed out")
        }
      }

      // Grab a real covered (URL, machine) from each embedded index.
      let dispIndex = try DisplayCalibrationRestoreImages.decodeIndex(
        DisplayCalibrationRestoreImages.embeddedIndex()
      )
      let dispImage = try XCTUnwrap(dispIndex.images.first)
      let dispURL = try XCTUnwrap(URL(string: dispImage.url))
      let dispMachine = String(try XCTUnwrap(dispImage.boards.keys.first).dropLast(2))

      do {
        _ = try await NativeDisplayCalibrationInputs.prepareLive(
          stubSource: dispURL,
          machine: dispMachine,
          scratchParent: tempRoot,
          decryptor: ScriptedDecryptor(throwCancel: true)
        )
        XCTFail("expected CancellationError from display calibration")
      } catch is CancellationError {}

      let dispSkipped = try await NativeDisplayCalibrationInputs.prepareLive(
        stubSource: dispURL,
        machine: dispMachine,
        scratchParent: tempRoot,
        decryptor: ScriptedDecryptor(throwCancel: false)
      )
      XCTAssertTrue(dispSkipped.files.isEmpty)
      XCTAssertTrue(dispSkipped.skippedReason?.contains("timed out") == true)

      let ispIndex = try ISPANERestoreImages.decodeIndex(ISPANERestoreImages.embeddedIndex())
      let ispImage = try XCTUnwrap(ispIndex.images.first)
      let ispURL = try XCTUnwrap(URL(string: ispImage.url))
      let ispMachine = String(try XCTUnwrap(ispImage.boards.keys.first).dropLast(2))

      do {
        _ = try await NativeISPANEInputs.prepareLive(
          stubSource: ispURL,
          machine: ispMachine,
          scratchParent: tempRoot,
          decryptor: ScriptedDecryptor(throwCancel: true)
        )
        XCTFail("expected CancellationError from ISP/ANE")
      } catch is CancellationError {}

      let ispSkipped = try await NativeISPANEInputs.prepareLive(
        stubSource: ispURL,
        machine: ispMachine,
        scratchParent: tempRoot,
        decryptor: ScriptedDecryptor(throwCancel: false)
      )
      XCTAssertNil(ispSkipped.file)
      XCTAssertTrue(ispSkipped.skippedReason?.contains("timed out") == true)
    }

    // MARK: - Empty Section Omission

    func testEmptyWave2SectionsOmittedFromJSON() throws {
      let encoded = try JSONEncoder().encode(IPSWInputsCaptureSection())
      let raw = String(decoding: encoded, as: UTF8.self)
      for key in [
        "audio_tuning_files",
        "display_calibration_files",
        "display_vendor_calibration",
        "isp_ane_file",
        "centauri_files",
        "touchscreen_firmware",
      ] {
        XCTAssertFalse(raw.contains(key), "expected \(key) to be omitted when empty")
      }
      let iscEncoded = try JSONEncoder().encode(ISCFactoryCaptureSection())
      let iscRaw = String(decoding: iscEncoded, as: UTF8.self)
      for key in ["bwcl_record", "adcl_record", "dcfg_record", "gpcd_record"] {
        XCTAssertFalse(iscRaw.contains(key), "expected \(key) to be omitted when nil")
      }
    }

    func testExplicitWave2FactorySelectionAndSourceMetadataPreserved() throws {
      let tempRoot = FileManager.default.temporaryDirectory
        .appendingPathComponent("wave2b-acq-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(
        at: tempRoot, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      defer { try? FileManager.default.removeItem(at: tempRoot) }

      struct FactoryStubReader: LiveFirmwareInputReading {
        let entries: [LiveFactoryEntryDescriptor]
        let payload: Data
        var badISP: LiveCapturedFileSource? = nil
        func readISCPartitionImage(maxBytes: UInt64) throws -> Data? { nil }
        func listFactoryDataEntries() throws -> [LiveFactoryEntryDescriptor] { entries }
        func readFactoryDataEntry(named name: String, maxBytes: UInt64) throws -> Data {
          payload
        }
        func readIORegSnapshot(_ kind: IORegSnapshotKind, maxBytes: UInt64) throws -> Data? { nil }
        func readRecoveryInputs(maxBytes: UInt64) throws -> LiveRecoveryInputTree {
          LiveRecoveryInputTree()
        }
        func readIPSWInputs(maxBytes: UInt64) throws -> LiveIPSWInputTree {
          LiveIPSWInputTree(ispANEFile: badISP)
        }
        func readInstalledSystemWiFi(maxBytes: UInt64) throws -> LiveInstalledSystemWiFiTree? {
          nil
        }
      }

      let host = FirmwareHostMetadata(
        deviceClass: "j616sap",
        deviceIdentifier: "apple,j616s",
        chipID: "0x6040",
        macOSVersion: "27.2",
        sfrVersion: "26.2.123.0.0,0",
        requiredPeripherals: []
      )
      // 17 MiB > 16 MiB legacy cap, <= 32 MiB Wave 2 cap.
      let bigRecord = Data(repeating: 0x42, count: 17 << 20)
      let staging1 = tempRoot.appendingPathComponent("s1", isDirectory: true)
      try FileManager.default.createDirectory(
        at: staging1, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      let acquired = try PrivilegedFirmwareAcquisition(expectedOwner: geteuid()).acquire(
        request: FirmwareAcquisitionRequest(
          host: host,
          collectHmCARecords: false,
          collectWave2FactoryRecords: false,
          requestedIORegSnapshots: [],
          collectInstalledSystemWiFi: false,
          explicitFactoryRecordNames: ["BWCl-123"]
        ),
        reader: FactoryStubReader(
          entries: [
            LiveFactoryEntryDescriptor(
              name: "BWCl-123",
              isRegularFile: true,
              isSymlink: false,
              sizeBytes: UInt64(bigRecord.count)
            )
          ],
          payload: bigRecord
        ),
        stagingParentDirectory: staging1
      )
      XCTAssertEqual(acquired.manifest.iscFactory.bwclRecord?.sizeBytes, UInt64(bigRecord.count))

      // Non-regular ISP source metadata must be rejected instead of overwritten.
      let staging2 = tempRoot.appendingPathComponent("s2", isDirectory: true)
      try FileManager.default.createDirectory(
        at: staging2, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      XCTAssertThrowsError(
        try PrivilegedFirmwareAcquisition(expectedOwner: geteuid()).acquire(
          request: FirmwareAcquisitionRequest(
            host: host,
            collectHmCARecords: false,
            requestedIORegSnapshots: [],
            collectInstalledSystemWiFi: false
          ),
          reader: FactoryStubReader(
            entries: [],
            payload: Data(),
            badISP: LiveCapturedFileSource(
              relativePath: "ispane.afpp",
              data: Data("AFPP".utf8),
              isSymlink: false,
              isRegularFile: false
            )
          ),
          stagingParentDirectory: staging2
        )
      )
    }

    func testKSeriesOLEDMultitouchAndCentauriEndToEndExtraction() throws {
      let tempRoot = FileManager.default.temporaryDirectory
        .appendingPathComponent("wave2b-k116c-\(UUID().uuidString)", isDirectory: true)
      let stagingParent = tempRoot.appendingPathComponent("staging", isDirectory: true)
      let outputDir = tempRoot.appendingPathComponent("output", isDirectory: true)
      try FileManager.default.createDirectory(
        at: stagingParent, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700]
      )
      try FileManager.default.createDirectory(
        at: outputDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      defer { try? FileManager.default.removeItem(at: tempRoot) }

      let trackpadXML =
        "<dict><key>C1FE0,0</key><array>"
        + "<dict><key>Type</key><string>Config</string>"
        + "<key>Config</key><dict><key>Interface Config</key><array>"
        + "<dict><key>bInterfaceNumber</key><integer>0</integer></dict>"
        + "</array></dict></dict></array></dict>"
      let mtIM4P = makeIM4P(type: "mtfw", payload: Data(trackpadXML.utf8))

      var ftab = Data(repeating: 0x00, count: 0x40)
      ftab.replaceSubrange(0x20..<0x28, with: Data("rkosftab".utf8))
      let ticket = makeIM4M()

      struct K116CStubReader: LiveFirmwareInputReading {
        let mtIM4P: Data
        let ftab: Data
        let ticket: Data
        func readISCPartitionImage(maxBytes: UInt64) throws -> Data? { nil }
        func listFactoryDataEntries() throws -> [LiveFactoryEntryDescriptor] { [] }
        func readFactoryDataEntry(named name: String, maxBytes: UInt64) throws -> Data {
          throw POSIXError(.ENOENT)
        }
        func readIORegSnapshot(_ kind: IORegSnapshotKind, maxBytes: UInt64) throws -> Data? { nil }
        func readRecoveryInputs(maxBytes: UInt64) throws -> LiveRecoveryInputTree {
          LiveRecoveryInputTree()
        }
        func readIPSWInputs(maxBytes: UInt64) throws -> LiveIPSWInputTree {
          LiveIPSWInputTree(
            fudFirmwareFiles: [
              LiveCapturedFileSource(relativePath: "k116c/Multitouch.im4p", data: mtIM4P),
              // Non-board stems must be ignored without breaking extraction.
              LiveCapturedFileSource(relativePath: "kfoo/Multitouch.im4p", data: mtIM4P),
              LiveCapturedFileSource(relativePath: "Firmware/Multitouch.im4p", data: mtIM4P),
            ],
            centauriFiles: [
              LiveCapturedFileSource(relativePath: "ftab.bin", data: ftab),
              LiveCapturedFileSource(relativePath: "centauri.k116cap.im4m", data: ticket),
            ]
          )
        }
        func readInstalledSystemWiFi(maxBytes: UInt64) throws -> LiveInstalledSystemWiFiTree? {
          nil
        }
      }

      let host = FirmwareHostMetadata(
        deviceClass: "k116cap",
        deviceIdentifier: "apple,k116c",
        chipID: "0x6050",
        macOSVersion: "27.2",
        sfrVersion: "26.2.125.8.0,0",
        requiredPeripherals: []
      )
      let acquired = try PrivilegedFirmwareAcquisition(expectedOwner: geteuid()).acquire(
        request: FirmwareAcquisitionRequest(
          host: host,
          collectHmCARecords: false,
          requestedIORegSnapshots: [],
          collectInstalledSystemWiFi: false
        ),
        reader: K116CStubReader(mtIM4P: mtIM4P, ftab: ftab, ticket: ticket),
        stagingParentDirectory: stagingParent
      )
      let parsed = try SwiftOfflineFirmwareParserAdapter(expectedOwner: geteuid()).parse(
        bundle: acquired,
        outputDirectory: outputDir
      )
      XCTAssertNotNil(parsed.paritySnapshot.manifestEntries["apple/tpmtfw-k116c.bin"])
      XCTAssertNil(parsed.paritySnapshot.manifestEntries["apple/tpmtfw-kfoo.bin"])
      XCTAssertNil(parsed.paritySnapshot.manifestEntries["apple/tpmtfw-Firmware.bin"])
      XCTAssertNotNil(parsed.paritySnapshot.manifestEntries["apple/centauri/k116c-ftab.bin"])
      XCTAssertNotNil(parsed.paritySnapshot.fallbackArchiveEntries["centauri/k116c/ftab.bin"])
    }
  }
#endif
