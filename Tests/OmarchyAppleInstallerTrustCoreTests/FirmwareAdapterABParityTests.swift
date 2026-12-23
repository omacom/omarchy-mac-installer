#if os(macOS)
  import CryptoKit
  import Darwin
  import Foundation
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  /// Head-to-head differential parity and security test suite comparing
  /// Adapter A (`PythonOfflineFirmwareParserAdapter` invoking the real offline
  /// Python worker against the locked `.28` `asahi_firmware` archive +
  /// `Engine/overlay/src`) and Adapter B (`SwiftOfflineFirmwareParserAdapter`
  /// running Phase 6's pure-Swift parsers) on the EXACT SAME
  /// `AcquiredFirmwareBundle` produced by `PrivilegedFirmwareAcquisition`.
  ///
  /// Strictly synthetic fixtures only — zero real Apple firmware, regulatory
  /// tables, or per-device factory-cache data are stored or read.
  final class FirmwareAdapterABParityTests: XCTestCase {
    private static let engine28ArchiveSHA256 =
      "0cf1aa87760f90a545298b7cef737c9b497f2cad421d79ac59f557a81f2eb146"

    private var tempRoot: URL!

    override func setUpWithError() throws {
      try super.setUpWithError()
      let base = FileManager.default.temporaryDirectory.appendingPathComponent(
        "omarchy-fw-ab-parity-\(UUID().uuidString.lowercased())",
        isDirectory: true
      )
      try FileManager.default.createDirectory(
        at: base,
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
      guard let real = FirmwareBundlePOSIX.realpathString(at: base.path) else {
        XCTFail("could not resolve tempRoot")
        return
      }
      tempRoot = URL(fileURLWithPath: real, isDirectory: true)
      _ = chmod(tempRoot.path, 0o700)
    }

    override func tearDownWithError() throws {
      if let tempRoot {
        try? FileManager.default.removeItem(at: tempRoot)
      }
      try super.tearDownWithError()
    }

    // MARK: - Helpers

    private func repoRootURL() -> URL {
      URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
    }

    private func makePrivateDir(_ name: String) throws -> URL {
      let dir = tempRoot.appendingPathComponent(name, isDirectory: true)
      try FileManager.default.createDirectory(
        at: dir,
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
      _ = chmod(dir.path, 0o700)
      return dir
    }

    private func sha256Hex(_ data: Data) -> String {
      SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private func sha256FileHex(atPath path: String) throws -> String {
      let handle = try FileHandle(forReadingFrom: URL(fileURLWithPath: path))
      defer { try? handle.close() }
      var hasher = SHA256()
      while true {
        let chunk = handle.readData(ofLength: 1 << 20)
        if chunk.isEmpty { break }
        hasher.update(data: chunk)
      }
      return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    private func findPython3URL() -> URL {
      for candidate in ["/usr/bin/python3", "/opt/homebrew/bin/python3", "/usr/local/bin/python3"]
      where FileManager.default.isExecutableFile(atPath: candidate) {
        return URL(fileURLWithPath: candidate)
      }
      return URL(fileURLWithPath: "/usr/bin/python3")
    }

    private func requireEngine28PythonDir() throws -> URL {
      let archivePath: String
      if let override = ProcessInfo.processInfo.environment["OMARCHY_ENGINE_28_ARCHIVE"],
        !override.isEmpty
      {
        archivePath = override
      } else {
        archivePath =
          FileManager.default.homeDirectoryForCurrentUser
          .appendingPathComponent(".cache/omarchy-engine/\(Self.engine28ArchiveSHA256)").path
      }
      guard FileManager.default.isReadableFile(atPath: archivePath) else {
        if ProcessInfo.processInfo.environment["OMARCHY_REQUIRE_ENGINE_28"] == "1" {
          XCTFail("Locked .28 engine archive required at \(archivePath)")
        }
        throw XCTSkip("Locked .28 engine archive absent at \(archivePath)")
      }
      let actualSHA = try sha256FileHex(atPath: archivePath)
      XCTAssertEqual(actualSHA, Self.engine28ArchiveSHA256)
      guard actualSHA == Self.engine28ArchiveSHA256 else {
        throw NSError(domain: "Engine28Integrity", code: 1)
      }

      let extractDir = try makePrivateDir("engine28-\(UUID().uuidString.prefix(8))")
      let process = Process()
      process.executableURL = URL(fileURLWithPath: "/usr/bin/tar")
      process.arguments = [
        "-xzf", archivePath,
        "-C", extractDir.path,
        "--exclude", "./Frameworks",
        "--exclude", "./bin",
        "--exclude", "./boot",
      ]
      let stderrPipe = Pipe()
      process.standardError = stderrPipe
      try process.run()
      process.waitUntilExit()
      guard process.terminationStatus == 0 else {
        let err = String(
          decoding: stderrPipe.fileHandleForReading.readDataToEndOfFile(),
          as: UTF8.self
        )
        XCTFail("Failed to extract .28 engine python modules: \(err)")
        throw NSError(domain: "Engine28Extract", code: Int(process.terminationStatus))
      }
      return extractDir
    }

    private func makeAdapterA(engine28Dir: URL) -> PythonOfflineFirmwareParserAdapter {
      let overlaySrc = repoRootURL().appendingPathComponent("Engine/overlay/src", isDirectory: true)
      return PythonOfflineFirmwareParserAdapter(
        pythonExecutableURL: findPython3URL(),
        workerModuleSearchPaths: [overlaySrc, engine28Dir],
        timeout: 30
      )
    }

    private func makeISPBlob(magic: UInt32, size: Int, fill: UInt8) -> Data {
      let aligned = (size + 63) & ~63
      var data = Data()
      let words: [UInt32] = [magic, 1, 0, 0, 0x0100_0000, 0x0001_0000, 0, 0x03C0_0000]
      for w in words {
        var be = w.bigEndian
        withUnsafeBytes(of: &be) { data.append(contentsOf: $0) }
      }
      data.append(Data(repeating: fill, count: aligned - 32))
      let rem = data.count % 0x1000
      if rem != 0 {
        data.append(Data(repeating: 0, count: 0x1000 - rem))
      }
      return data
    }

    private func der(_ tag: UInt8, _ body: Data) -> Data {
      var out = Data([tag])
      let n = body.count
      if n < 0x80 {
        out.append(UInt8(n))
      } else {
        var lenBytes: [UInt8] = []
        var rem = n
        while rem > 0 {
          lenBytes.insert(UInt8(rem & 0xFF), at: 0)
          rem >>= 8
        }
        out.append(0x80 | UInt8(lenBytes.count))
        out.append(contentsOf: lenBytes)
      }
      out.append(body)
      return out
    }

    private func makeIM4P(name: String, payload: Data, desc: String = "synthetic") -> Data {
      der(
        0x30,
        der(0x16, Data("IM4P".utf8))
          + der(0x16, Data(name.utf8))
          + der(0x16, Data(desc.utf8))
          + der(0x04, payload)
      )
    }

    private func makeSyntheticKernelcache(asmediaPayload: Data? = nil) -> Data {
      let payload = asmediaPayload ?? Data(repeating: 0xAB, count: 0x18000)
      var raw = Data("KERNEL_PREFIX".utf8)
      raw.append(Data("2214A_RCFG".utf8))
      raw.append(Data(repeating: 0, count: 0x2F - 10))
      var sizeLE = UInt32(payload.count).littleEndian
      withUnsafeBytes(of: &sizeLE) { raw.append(contentsOf: $0) }
      raw.append(payload)
      return makeIM4P(name: "krnl", payload: raw)
    }

    private func makeTrackpadMTFWIM4P(deviceKey: String) -> Data {
      let xml =
        "<dict><key>\(deviceKey)</key><array>"
        + "<dict><key>Type</key><string>Config</string>"
        + "<key>Config</key><dict><key>Interface Config</key><array>"
        + "<dict><key>bInterfaceNumber</key><integer>0</integer></dict>"
        + "</array></dict></dict></array></dict>"
      return makeIM4P(name: "mtfw", payload: Data(xml.utf8))
    }

    private func makeLSCIBlob() -> Data {
      var bytes = [UInt8](repeating: 0, count: 156)
      bytes[0] = 0x05
      bytes[1] = 0x04
      bytes[4] = 156
      bytes[5] = 0
      let coeffs: [Int32] = [65536, 131072, -32768, 65536, 0]
      for (i, c) in coeffs.enumerated() {
        var le = c.littleEndian
        withUnsafeBytes(of: &le) { buf in
          for (j, b) in buf.enumerated() { bytes[28 + i * 4 + j] = b }
        }
      }
      for offset in [58, 60, 62, 64, 66, 68] {
        bytes[offset] = 255
        bytes[offset + 1] = 0
      }
      return Data(bytes)
    }

    private func makePlist(_ object: Any) throws -> Data {
      try PropertyListSerialization.data(fromPropertyList: object, format: .xml, options: 0)
    }

    private func makeSyntheticFSC2IMG4() -> Data {
      let payload = Data("CALB".utf8) + Data(repeating: 0x5A, count: 300)
      let im4p = der(
        0x30,
        der(0x16, Data("IM4P".utf8))
          + der(0x16, Data("FSC2".utf8))
          + der(0x16, Data("mesa".utf8))
          + der(0x04, payload)
      )
      let manifest = der(0xA0, der(0x30, der(0x16, Data("IM4M".utf8))))
      return der(0x30, der(0x16, Data("IMG4".utf8)) + im4p + manifest)
    }

    private func makeSyntheticSeal() -> Data {
      der(
        0x30,
        der(0x16, Data("IM4M".utf8))
          + der(0x02, Data([0]))
          + der(0x04, Data("sealing manifest".utf8))
      )
    }

    private func assertZeroLeftoverScratchDirectories(in directory: URL) throws {
      let names = try FileManager.default.contentsOfDirectory(atPath: directory.path)
      let scratch = names.filter { $0.hasPrefix(".omarchy-fw-parse-") }
      XCTAssertEqual(scratch, [], "leftover scratch directories found: \(scratch)")
    }

    // MARK: - 1. M1 Pro: Adapter A (.28 Python) vs Adapter B (Pure Swift) Exact Parity

    func testAdapterAVsAdapterBExactParityOnM1ProWithHardlinksAndHmCA() throws {
      let engine28Dir = try requireEngine28PythonDir()
      let stagingParent = try makePrivateDir("ab-m1-acq")
      let outA = try makePrivateDir("ab-m1-out-a")
      let outB = try makePrivateDir("ab-m1-out-b")

      let reader = ParityMockLiveFirmwareReader()
      let sharedWiFi = Data("IDENTICAL_WIFI_BLOB_VERIFYING_TAR_HARDLINK_AND_CPIO_NLINK".utf8)
      reader.recoveryInputs = LiveRecoveryInputTree(
        wifiFiles: [
          LiveCapturedFileSource(relativePath: "C-4387__s-C2/j314s.trx", data: sharedWiFi),
          LiveCapturedFileSource(relativePath: "C-4387__s-C2/j314s.clmb", data: sharedWiFi),
          LiveCapturedFileSource(
            relativePath: "C-4387__s-C2/P-j314s_M-SPPR.txt",
            data: Data("  ccode=US\r\nboardrev=0x1100\r\n".utf8)
          ),
        ],
        bluetoothFiles: [
          LiveCapturedFileSource(
            relativePath: "bcm4387c2_PCIE_j314s_USI.bin",
            data: Data("bt-bin-m1pro".utf8)
          ),
          LiveCapturedFileSource(
            relativePath: "bcm4387c2_PCIE_j314s_USI.ptb",
            data: Data("bt-ptb-m1pro".utf8)
          ),
        ],
        cameraDaemons: [
          LiveCapturedFileSource(
            relativePath: "usr/sbin/appleh13camerad",
            data: makeISPBlob(magic: 0x1921_0106, size: 0xAD40, fill: 0x41)
          )
        ]
      )
      reader.ipswInputs = LiveIPSWInputTree(
        fudFirmwareFiles: [
          LiveCapturedFileSource(
            relativePath: "j314s/Multitouch.im4p",
            data: makeTrackpadMTFWIM4P(deviceKey: "C1FD0,0")
          )
        ],
        kernelcache: LiveCapturedFileSource(
          relativePath: "kernelcache.release.mac13g",
          data: makeSyntheticKernelcache()
        )
      )
      reader.ioregSnapshots[.wlan] = try makePlist([
        [
          "IORegistryEntryName": "wlan",
          "compatible": Data("wlan-pcie,bcm4387\0".utf8),
          "vendor-id": Data([0xE4, 0x14, 0x00, 0x00]),
          "module-instance": Data("j314s\0".utf8),
        ]
      ])
      reader.ioregSnapshots[.als] = try makePlist([
        [
          "IORegistryEntryName": "als",
          "IORegistryEntryChildren": [
            [
              "IORegistryEntryChildren": [
                ["IORegistryEntryChildren": [["CalibrationData": Data("ALS_CAL_M1PRO".utf8)]]]
              ]
            ]
          ],
        ]
      ])
      reader.factoryEntries = [
        LiveFactoryEntryDescriptor(name: "HmCA0001", sizeBytes: 12),
        LiveFactoryEntryDescriptor(name: "MSRk-0000", sizeBytes: 12),
      ]
      reader.factoryBlobs = [
        "HmCA0001": Data("HMCA_RAW_CAL".utf8),
        "MSRk-0000": Data("FORBIDDENKEY".utf8),
      ]

      let host = FirmwareHostMetadata(
        deviceClass: "j314sap",
        deviceIdentifier: "apple,j314s",
        chipID: "0x6000",
        macOSVersion: "26.6.2",
        sfrVersion: "26.6.83.0.0,0",
        requiredPeripherals: [.wifi, .bluetooth, .camera, .multitouch, .asmedia, .als]
      )
      let bundle = try PrivilegedFirmwareAcquisition().acquire(
        request: FirmwareAcquisitionRequest.standard(for: host),
        reader: reader,
        stagingParentDirectory: stagingParent
      )

      let adapterA = makeAdapterA(engine28Dir: engine28Dir)
      let adapterB = SwiftOfflineFirmwareParserAdapter()

      let resultA = try adapterA.parse(bundle: bundle, outputDirectory: outA)
      let resultB = try adapterB.parse(bundle: bundle, outputDirectory: outB)

      let parity = try FirmwareOutputParityReport.compare(
        baselineOutputDirectory: outA,
        baselineLabel: "adapter-a-python28",
        candidateOutputDirectory: outB,
        candidateLabel: "adapter-b-swift"
      )
      XCTAssertTrue(parity.isExactMatch, "Adapter A vs B parity diffs: \(parity.differences)")
      XCTAssertEqual(resultA.manifestTxt.sha256, resultB.manifestTxt.sha256)
      XCTAssertEqual(resultA.firmwareCPIO.sha256, resultB.firmwareCPIO.sha256)
      XCTAssertEqual(resultA.optionalASMediaBinary?.sha256, resultB.optionalASMediaBinary?.sha256)
      XCTAssertEqual(resultA.warnings, resultB.warnings)
      XCTAssertEqual(
        resultB.paritySnapshot.tarEntries.values.filter { $0.kind == .hardlink }.count,
        1
      )
      XCTAssertEqual(
        resultB.paritySnapshot.cpioEntries.values.filter { $0.nlink == 2 }.count,
        2
      )
      // Strictly zero MSRk-* ever read or emitted.
      XCTAssertFalse(reader.openedFactoryNames.contains("MSRk-0000"))
      XCTAssertFalse(
        resultB.paritySnapshot.manifestEntries.keys.contains { $0.lowercased().contains("msrk") }
      )
      try assertZeroLeftoverScratchDirectories(in: tempRoot)
    }

    // MARK: - 2. M4 J715: Decoupled H16 IMX958 + Installed-System Wi-Fi Fallback + Recovery ASMedia

    func testAdapterAVsAdapterBExactParityOnM4J715DecoupledH16AndInstalledSystemWiFiFallback()
      throws
    {
      let engine28Dir = try requireEngine28PythonDir()
      let stagingParent = try makePrivateDir("ab-j715-acq")
      let outA = try makePrivateDir("ab-j715-out-a")
      let outB = try makePrivateDir("ab-j715-out-b")

      let reader = ParityMockLiveFirmwareReader()
      // Recovery lacks C-4388__s-C2 j715 Wi-Fi; sealed read-only installed macOS carries it.
      reader.recoveryInputs = LiveRecoveryInputTree(
        wifiFiles: [
          LiveCapturedFileSource(
            relativePath: "C-4387__s-C2/j314s.trx",
            data: Data("recovery-other-board".utf8)
          )
        ],
        bluetoothFiles: [
          LiveCapturedFileSource(
            relativePath: "bcm4388c2_PCIE_j715_USI.bin",
            data: Data("j715-bt-bin".utf8)
          ),
          LiveCapturedFileSource(
            relativePath: "bcm4388c2_PCIE_j715_USI.ptb",
            data: Data("j715-bt-ptb".utf8)
          ),
        ],
        cameraDaemons: [
          LiveCapturedFileSource(
            relativePath: "usr/libexec/appleh16camerad",
            data: makeISPBlob(magic: 0x2224_0106, size: 0x6FF4, fill: 0x61)
              + makeISPBlob(magic: 0x2226_0201, size: 0x6FF4, fill: 0x62)
              + makeISPBlob(magic: 0x1921_0106, size: 0xAD40, fill: 0x63)
          )
        ],
        multitouchFiles: [
          LiveCapturedFileSource(
            relativePath: "tpmtfw-j715.bin",
            data: Data("raw-recovery-mt-j715".utf8)
          )
        ],
        alsFiles: [
          LiveCapturedFileSource(
            relativePath: "aop-als-cal.bin",
            data: Data("RECOVERY_ALS_J715".utf8)
          )
        ],
        asmediaFiles: [
          LiveCapturedFileSource(
            relativePath: "asm2214a-apple.bin",
            data: Data(repeating: 0xCD, count: 0x18000)
          )
        ]
      )
      reader.installedSystemWiFi = LiveInstalledSystemWiFiTree(
        sourceVolumeReadOnly: true,
        files: [
          LiveCapturedFileSource(
            relativePath: "C-4388__s-C2/j715.trx",
            data: Data("j715-wifi-bin-from-macos".utf8)
          ),
          LiveCapturedFileSource(
            relativePath: "C-4388__s-C2/j715.clmb",
            data: Data("j715-wifi-clm-from-macos".utf8)
          ),
          LiveCapturedFileSource(
            relativePath: "C-4388__s-C2/P-j715_M-SPPR.txt",
            data: Data("macaddr=00:11:22:33:44:55\r\nccode=AU\r\n".utf8)
          ),
        ]
      )
      reader.ioregSnapshots[.wlan] = try makePlist([
        [
          "IORegistryEntryName": "wlan",
          "compatible": Data("wlan-pcie,bcm4388\0".utf8),
          "vendor-id": Data([0xE4, 0x14, 0x00, 0x00]),
          "module-instance": Data("j715\0".utf8),
        ]
      ])

      let host = FirmwareHostMetadata(
        deviceClass: "j715ap",
        deviceIdentifier: "apple,j715",
        chipID: "0x6041",
        macOSVersion: "26.6.2",
        sfrVersion: "26.6.83.0.0,0",
        requiredPeripherals: [.wifi, .bluetooth, .camera, .multitouch, .asmedia, .als]
      )
      let bundle = try PrivilegedFirmwareAcquisition().acquire(
        request: FirmwareAcquisitionRequest.standard(for: host),
        reader: reader,
        stagingParentDirectory: stagingParent
      )

      let adapterA = makeAdapterA(engine28Dir: engine28Dir)
      let adapterB = SwiftOfflineFirmwareParserAdapter()

      let resultA = try adapterA.parse(bundle: bundle, outputDirectory: outA)
      let resultB = try adapterB.parse(bundle: bundle, outputDirectory: outB)

      let parity = try FirmwareOutputParityReport.compare(
        baselineOutputDirectory: outA,
        baselineLabel: "adapter-a-python28",
        candidateOutputDirectory: outB,
        candidateLabel: "adapter-b-swift"
      )
      XCTAssertTrue(parity.isExactMatch, "J715 Adapter A vs B diffs: \(parity.differences)")
      XCTAssertEqual(resultA.manifestTxt.sha256, resultB.manifestTxt.sha256)
      XCTAssertEqual(resultA.firmwareCPIO.sha256, resultB.firmwareCPIO.sha256)
      XCTAssertNotNil(resultB.paritySnapshot.manifestEntries["apple/isp_2224_01XX.dat"])
      XCTAssertNotNil(resultB.paritySnapshot.manifestEntries["apple/isp_2226_02XX.dat"])
      XCTAssertNotNil(
        resultB.paritySnapshot.manifestEntries["brcm/brcmfmac4388c2-pcie.apple,j715.bin"]
      )
      XCTAssertNotNil(resultB.optionalASMediaBinary)
      try assertZeroLeftoverScratchDirectories(in: tempRoot)
    }

    // MARK: - 3. MacBook Neo (J700): 3 ISP + C1FE + LSCI + Carved & Resealed Mesa FSC2 + Zero MSRk

    func testAdapterAVsAdapterBExactParityOnMacBookNeoWithCarvedMesaFSC2Reseal() throws {
      let engine28Dir = try requireEngine28PythonDir()
      let stagingParent = try makePrivateDir("ab-neo-acq")
      let outA = try makePrivateDir("ab-neo-out-a")
      let outB = try makePrivateDir("ab-neo-out-b")

      let fsc2 = makeSyntheticFSC2IMG4()
      let seal = makeSyntheticSeal()
      let trust = Data("TRUST_OBJECT_PAYLOAD_SYNTHETIC_NEO".utf8)
      let trustSHA = sha256Hex(trust)

      let reader = ParityMockLiveFirmwareReader()
      reader.iscPartitionBytes =
        Data(repeating: 0x00, count: 128) + fsc2 + Data(repeating: 0xFF, count: 128)
      reader.factoryEntries = [
        LiveFactoryEntryDescriptor(name: "seal-0001", sizeBytes: UInt64(seal.count)),
        LiveFactoryEntryDescriptor(
          name: "trustobject-\(trustSHA)",
          sizeBytes: UInt64(trust.count)
        ),
        LiveFactoryEntryDescriptor(name: "trustobject-current", sizeBytes: UInt64(trust.count)),
        LiveFactoryEntryDescriptor(name: "MSRk-0000", sizeBytes: 16),
      ]
      reader.factoryBlobs = [
        "seal-0001": seal,
        "trustobject-\(trustSHA)": trust,
        "trustobject-current": trust,
        "MSRk-0000": Data("TOPSECRET_MSRK!!".utf8),
      ]
      reader.recoveryInputs = LiveRecoveryInputTree(
        cameraDaemons: [
          LiveCapturedFileSource(
            relativePath: "usr/libexec/appleh16camerad",
            data: makeISPBlob(magic: 0x1921_0106, size: 0xAD40, fill: 0x21)
              + makeISPBlob(magic: 0x1922_0201, size: 0xAD40, fill: 0x22)
              + makeISPBlob(magic: 0x1925_0306, size: 0xCBC0, fill: 0x25)
          )
        ]
      )
      reader.ipswInputs = LiveIPSWInputTree(
        fudFirmwareFiles: [
          LiveCapturedFileSource(
            relativePath: "j700/Multitouch.im4p",
            data: makeTrackpadMTFWIM4P(deviceKey: "C1FE0,0")
          )
        ]
      )
      reader.ioregSnapshots[.exbrightLSCI] = try makePlist([
        ["IORegistryEntryName": "exbright", "LSCI": makeLSCIBlob()]
      ])
      reader.ioregSnapshots[.armIOSPI2] = try makePlist([
        [
          "IORegistryEntryName": "arm-io",
          "IORegistryEntryChildren": [["IORegistryEntryName": "spi2@385108000"]],
        ]
      ])

      let host = FirmwareHostMetadata(
        deviceClass: "j700ap",
        deviceIdentifier: "apple,j700",
        chipID: "0x8140",
        macOSVersion: "26.6.2",
        sfrVersion: "26.6.83.0.0,0",
        requiredPeripherals: [.touchID],
        optionalPeripherals: [.radio]
      )
      let bundle = try PrivilegedFirmwareAcquisition().acquire(
        request: FirmwareAcquisitionRequest.standard(for: host),
        reader: reader,
        stagingParentDirectory: stagingParent
      )

      let adapterA = makeAdapterA(engine28Dir: engine28Dir)
      let adapterB = SwiftOfflineFirmwareParserAdapter()

      let resultA = try adapterA.parse(bundle: bundle, outputDirectory: outA)
      let resultB = try adapterB.parse(bundle: bundle, outputDirectory: outB)

      let parity = try FirmwareOutputParityReport.compare(
        baselineOutputDirectory: outA,
        baselineLabel: "adapter-a-python28",
        candidateOutputDirectory: outB,
        candidateLabel: "adapter-b-swift"
      )
      XCTAssertTrue(parity.isExactMatch, "Neo Adapter A vs B diffs: \(parity.differences)")
      XCTAssertEqual(resultA.manifestTxt.sha256, resultB.manifestTxt.sha256)
      XCTAssertEqual(resultA.firmwareCPIO.sha256, resultB.firmwareCPIO.sha256)
      XCTAssertNotNil(resultB.paritySnapshot.manifestEntries["apple/mesacal-j700.bin"])
      XCTAssertNotNil(resultB.paritySnapshot.manifestEntries["apple/tpmtfw-j700.bin"])
      XCTAssertNotNil(resultB.paritySnapshot.manifestEntries["apple/j700-aop-als-cal.bin"])
      XCTAssertEqual(
        Set(resultA.warnings.map(\.code)),
        Set(["neo_radio_optional_unavailable"])
      )
      XCTAssertEqual(
        Set(resultB.warnings.map(\.code)),
        Set(["neo_radio_optional_unavailable"])
      )
      XCTAssertFalse(reader.openedFactoryNames.contains("MSRk-0000"))
      XCTAssertFalse(
        resultB.paritySnapshot.manifestEntries.keys.contains { $0.lowercased().contains("msrk") }
      )
      try assertZeroLeftoverScratchDirectories(in: tempRoot)
    }

    // MARK: - 4. Adapter B Security & Fail-Closed Contract Tests

    func testAdapterBEnforcesSecurityBoundariesFailClosedAndCleansScratch() throws {
      let stagingParent = try makePrivateDir("ab-sec-acq")
      let reader = ParityMockLiveFirmwareReader()
      reader.recoveryInputs = LiveRecoveryInputTree(
        cameraDaemons: [
          LiveCapturedFileSource(
            relativePath: "usr/libexec/appleh16camerad",
            data: makeISPBlob(magic: 0x1921_0106, size: 0xAD40, fill: 0x21)
              + makeISPBlob(magic: 0x1922_0201, size: 0xAD40, fill: 0x22)
              + makeISPBlob(magic: 0x1925_0306, size: 0xCBC0, fill: 0x25)
          )
        ]
      )
      reader.ipswInputs = LiveIPSWInputTree(
        fudFirmwareFiles: [
          LiveCapturedFileSource(
            relativePath: "j700/Multitouch.im4p",
            data: makeTrackpadMTFWIM4P(deviceKey: "C1FE0,0")
          )
        ]
      )
      reader.ioregSnapshots[.exbrightLSCI] = try makePlist([
        ["IORegistryEntryName": "exbright", "LSCI": makeLSCIBlob()]
      ])
      reader.ioregSnapshots[.armIOSPI2] = try makePlist([
        [
          "IORegistryEntryName": "arm-io",
          "IORegistryEntryChildren": [["IORegistryEntryName": "spi2@385108000"]],
        ]
      ])

      let host = FirmwareHostMetadata(
        deviceClass: "j700ap",
        deviceIdentifier: "apple,j700",
        chipID: "0x8140",
        macOSVersion: "26.6.2",
        sfrVersion: "26.6.83.0.0,0",
        requiredPeripherals: [.radio, .touchID]
      )
      let bundle = try PrivilegedFirmwareAcquisition().acquire(
        request: FirmwareAcquisitionRequest.standard(for: host),
        reader: reader,
        stagingParentDirectory: stagingParent
      )

      let adapterB = SwiftOfflineFirmwareParserAdapter()

      // 1. Overlapping bundle and outputDirectory fails closed.
      XCTAssertThrowsError(
        try adapterB.parse(bundle: bundle, outputDirectory: bundle.bundleDirectoryURL)
      ) { error in
        guard case .overlappingPaths = error as? OfflineFirmwareParserError else {
          return XCTFail("expected overlappingPaths, got \(error)")
        }
      }

      // 2. Non-empty outputDirectory fails closed.
      let nonEmptyOut = try makePrivateDir("ab-sec-nonempty")
      try Data("stale".utf8).write(to: nonEmptyOut.appendingPathComponent("stale.txt"))
      XCTAssertThrowsError(try adapterB.parse(bundle: bundle, outputDirectory: nonEmptyOut)) {
        error in
        guard case .outputDirectoryNotEmpty = error as? OfflineFirmwareParserError else {
          return XCTFail("expected outputDirectoryNotEmpty, got \(error)")
        }
      }

      // 3. Stale manifestSHA256 rejected as bundleDigestChanged.
      let staleBundle = AcquiredFirmwareBundle(
        bundleDirectoryURL: bundle.bundleDirectoryURL,
        manifest: bundle.manifest,
        manifestSHA256: String(repeating: "0", count: 64),
        totalBytes: bundle.totalBytes
      )
      let staleOut = try makePrivateDir("ab-sec-stale")
      XCTAssertThrowsError(try adapterB.parse(bundle: staleBundle, outputDirectory: staleOut)) {
        error in
        XCTAssertEqual(error as? OfflineFirmwareParserError, .bundleDigestChanged)
      }

      // 4. Required Neo radio missing -> Adapter B fails closed, leaves outputDirectory empty.
      let reqOutB = try makePrivateDir("ab-sec-req-fail-b")
      XCTAssertThrowsError(try adapterB.parse(bundle: bundle, outputDirectory: reqOutB)) { error in
        guard case .nativeParserFailed(let code, _) = error as? OfflineFirmwareParserError else {
          return XCTFail("expected nativeParserFailed, got \(error)")
        }
        XCTAssertEqual(code, "neo_radio_firmware_failed")
      }
      XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: reqOutB.path), [])

      // 5. Post-acquisition file tamper rejected during bundle validation.
      let camURL = bundle.bundleDirectoryURL.appendingPathComponent(
        "recovery_inputs/usr/libexec/appleh16camerad"
      )
      try Data("TAMPERED".utf8).write(to: camURL)
      _ = chmod(camURL.path, 0o600)
      let tamperOut = try makePrivateDir("ab-sec-tamper")
      XCTAssertThrowsError(try adapterB.parse(bundle: bundle, outputDirectory: tamperOut)) {
        error in
        guard
          case .bundleValidationFailed(.sizeMismatch) = error as? OfflineFirmwareParserError
        else {
          return XCTFail("expected bundleValidationFailed(.sizeMismatch), got \(error)")
        }
      }
      XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: tamperOut.path), [])
      try assertZeroLeftoverScratchDirectories(in: tempRoot)
    }

    func testAdapterAAndAdapterBRequiredRadioFailureParityAndBundleManifestDigestBinding() throws {
      let engine28Dir = try requireEngine28PythonDir()
      let stagingParent = try makePrivateDir("ab-neg-parity-acq")
      let reader = ParityMockLiveFirmwareReader()
      reader.recoveryInputs = LiveRecoveryInputTree(
        cameraDaemons: [
          LiveCapturedFileSource(
            relativePath: "usr/libexec/appleh16camerad",
            data: makeISPBlob(magic: 0x1921_0106, size: 0xAD40, fill: 0x21)
              + makeISPBlob(magic: 0x1922_0201, size: 0xAD40, fill: 0x22)
              + makeISPBlob(magic: 0x1925_0306, size: 0xCBC0, fill: 0x25)
          )
        ]
      )
      reader.ipswInputs = LiveIPSWInputTree(
        fudFirmwareFiles: [
          LiveCapturedFileSource(
            relativePath: "j700/Multitouch.im4p",
            data: makeTrackpadMTFWIM4P(deviceKey: "C1FE0,0")
          )
        ]
      )
      reader.ioregSnapshots[.exbrightLSCI] = try makePlist([
        ["IORegistryEntryName": "exbright", "LSCI": makeLSCIBlob()]
      ])
      reader.ioregSnapshots[.armIOSPI2] = try makePlist([
        [
          "IORegistryEntryName": "arm-io",
          "IORegistryEntryChildren": [["IORegistryEntryName": "spi2@385108000"]],
        ]
      ])

      let reqHost = FirmwareHostMetadata(
        deviceClass: "j700ap",
        deviceIdentifier: "apple,j700",
        chipID: "0x8140",
        macOSVersion: "26.6.2",
        sfrVersion: "26.6.83.0.0,0",
        requiredPeripherals: [.radio, .touchID]
      )
      let reqBundle = try PrivilegedFirmwareAcquisition().acquire(
        request: FirmwareAcquisitionRequest.standard(for: reqHost),
        reader: reader,
        stagingParentDirectory: stagingParent
      )

      let adapterA = makeAdapterA(engine28Dir: engine28Dir)
      let adapterB = SwiftOfflineFirmwareParserAdapter()
      let reqOutA = try makePrivateDir("ab-neg-req-a")
      let reqOutB = try makePrivateDir("ab-neg-req-b")
      XCTAssertThrowsError(try adapterA.parse(bundle: reqBundle, outputDirectory: reqOutA)) {
        error in
        guard case .workerFailed(let code, _, let status) = error as? OfflineFirmwareParserError
        else {
          return XCTFail("expected workerFailed, got \(error)")
        }
        XCTAssertEqual(code, "neo_radio_firmware_failed")
        XCTAssertEqual(status, 1)
      }
      XCTAssertThrowsError(try adapterB.parse(bundle: reqBundle, outputDirectory: reqOutB)) {
        error in
        guard case .nativeParserFailed(let code, _) = error as? OfflineFirmwareParserError else {
          return XCTFail("expected nativeParserFailed, got \(error)")
        }
        XCTAssertEqual(code, "neo_radio_firmware_failed")
      }
      XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: reqOutA.path), [])
      XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: reqOutB.path), [])

      // Cross-process bundle identity binding (B1): if a rogue worker reports a
      // mismatched bundle_manifest_sha256 in result.json, Adapter A rejects with
      // bundleDigestChanged and publishes nothing!
      let optHost = FirmwareHostMetadata(
        deviceClass: "j700ap",
        deviceIdentifier: "apple,j700",
        chipID: "0x8140",
        macOSVersion: "26.6.2",
        sfrVersion: "26.6.83.0.0,0",
        requiredPeripherals: [],
        optionalPeripherals: [.radio, .touchID]
      )
      let optBundle = try PrivilegedFirmwareAcquisition().acquire(
        request: FirmwareAcquisitionRequest.standard(for: optHost),
        reader: reader,
        stagingParentDirectory: stagingParent
      )
      let badDigestDir = try makePrivateDir("ab-bad-manifest-sha-wrapper")
      let overlaySrc = repoRootURL().appendingPathComponent("Engine/overlay/src", isDirectory: true)
      let realWorker = overlaySrc.appendingPathComponent("omarchy_offline_firmware_worker.py").path
      let badDigestScript = """
        import importlib.util, json, os, sys
        spec = importlib.util.spec_from_file_location("real_w", \(String(reflecting: realWorker)))
        real_w = importlib.util.module_from_spec(spec)
        sys.modules["real_w"] = real_w
        spec.loader.exec_module(real_w)
        rc = real_w.main(sys.argv[1:])
        res_path = sys.argv[sys.argv.index("--result") + 1]
        data = json.loads(open(res_path, encoding="utf-8").read())
        data["bundle_manifest_sha256"] = "f" * 64
        with open(res_path, "w", encoding="utf-8") as f:
            json.dump(data, f)
        os.chmod(res_path, 0o600)
        sys.exit(rc)
        """
      try badDigestScript.write(
        to: badDigestDir.appendingPathComponent("omarchy_offline_firmware_worker.py"),
        atomically: true,
        encoding: .utf8
      )
      let spoofAdapter = PythonOfflineFirmwareParserAdapter(
        pythonExecutableURL: findPython3URL(),
        workerModuleSearchPaths: [badDigestDir, overlaySrc, engine28Dir],
        timeout: 30
      )
      let spoofOut = try makePrivateDir("ab-bad-manifest-sha-out")
      XCTAssertThrowsError(try spoofAdapter.parse(bundle: optBundle, outputDirectory: spoofOut)) {
        error in
        XCTAssertEqual(error as? OfflineFirmwareParserError, .bundleDigestChanged)
      }
      XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: spoofOut.path), [])
      try assertZeroLeftoverScratchDirectories(in: tempRoot)
    }

    // MARK: - 5. M2 (j493ap) Touch Bar + Trackpad: Adapter A vs Adapter B Exact Parity

    func testAdapterAVsAdapterBExactParityOnM2WithTouchBarAndTrackpad() throws {
      let engine28Dir = try requireEngine28PythonDir()
      let stagingParent = try makePrivateDir("ab-m2-acq")
      let outA = try makePrivateDir("ab-m2-out-a")
      let outB = try makePrivateDir("ab-m2-out-b")

      let reader = ParityMockLiveFirmwareReader()
      reader.recoveryInputs = LiveRecoveryInputTree(
        wifiFiles: [
          LiveCapturedFileSource(
            relativePath: "C-4387__s-C2/j493.trx",
            data: Data("m2-j493-wifi-trx".utf8)
          ),
          LiveCapturedFileSource(
            relativePath: "C-4387__s-C2/j493.clmb",
            data: Data("m2-j493-wifi-clmb".utf8)
          ),
          LiveCapturedFileSource(
            relativePath: "C-4387__s-C2/P-j493_M-SPPR.txt",
            data: Data("ccode=US\nboardrev=0x1200\n".utf8)
          ),
        ],
        bluetoothFiles: [
          LiveCapturedFileSource(
            relativePath: "bcm4387c2_PCIE_j493_AMKOR.bin",
            data: Data("m2-j493-bt-bin".utf8)
          ),
          LiveCapturedFileSource(
            relativePath: "bcm4387c2_PCIE_j493_AMKOR.ptb",
            data: Data("m2-j493-bt-ptb".utf8)
          ),
        ],
        cameraDaemons: [
          LiveCapturedFileSource(
            relativePath: "usr/sbin/appleh13camerad",
            data: makeISPBlob(magic: 0x1921_0106, size: 0xAD40, fill: 0x31)
              + makeISPBlob(magic: 0x1922_0201, size: 0xAD40, fill: 0x32)
          )
        ]
      )
      reader.ipswInputs = LiveIPSWInputTree(
        fudFirmwareFiles: [
          LiveCapturedFileSource(
            relativePath: "j493/Multitouch.im4p",
            data: makeMultiDeviceMTFWIM4P(deviceKeys: ["C1FD0,0", "C1FB0,0"])
          )
        ],
        kernelcache: LiveCapturedFileSource(
          relativePath: "kernelcache.release.mac14",
          data: makeSyntheticKernelcache(asmediaPayload: Data(repeating: 0x72, count: 0x18000))
        )
      )
      reader.ioregSnapshots[.wlan] = try makePlist([
        [
          "IORegistryEntryName": "wlan",
          "compatible": Data("wlan-pcie,bcm4387\0".utf8),
          "vendor-id": Data([0xE4, 0x14, 0x00, 0x00]),
          "module-instance": Data("j493\0".utf8),
        ]
      ])
      reader.ioregSnapshots[.als] = try makePlist([
        [
          "IORegistryEntryName": "als",
          "IORegistryEntryChildren": [
            [
              "IORegistryEntryChildren": [
                ["IORegistryEntryChildren": [["CalibrationData": Data("ALS_CAL_M2_J493".utf8)]]]
              ]
            ]
          ],
        ]
      ])

      let host = FirmwareHostMetadata(
        deviceClass: "j493ap",
        deviceIdentifier: "apple,j493",
        chipID: "0x8112",
        macOSVersion: "26.6.2",
        sfrVersion: "26.6.83.0.0,0",
        requiredPeripherals: [.wifi, .bluetooth, .camera, .multitouch, .asmedia, .als]
      )
      let bundle = try PrivilegedFirmwareAcquisition().acquire(
        request: FirmwareAcquisitionRequest.standard(for: host),
        reader: reader,
        stagingParentDirectory: stagingParent
      )

      let resultA = try makeAdapterA(engine28Dir: engine28Dir).parse(
        bundle: bundle, outputDirectory: outA
      )
      let resultB = try SwiftOfflineFirmwareParserAdapter().parse(
        bundle: bundle, outputDirectory: outB
      )

      let parity = try FirmwareOutputParityReport.compare(
        baselineOutputDirectory: outA,
        baselineLabel: "adapter-a-m2",
        candidateOutputDirectory: outB,
        candidateLabel: "adapter-b-m2"
      )
      XCTAssertTrue(parity.isExactMatch, "M2 Adapter A vs B diffs: \(parity.differences)")
      XCTAssertEqual(resultA.manifestTxt.sha256, resultB.manifestTxt.sha256)
      XCTAssertEqual(resultA.firmwareCPIO.sha256, resultB.firmwareCPIO.sha256)
      XCTAssertNotNil(resultB.paritySnapshot.manifestEntries["apple/tpmtfw-j493.bin"])
      XCTAssertNotNil(resultB.paritySnapshot.manifestEntries["apple/dfrmtfw-j493.bin"])
      try assertZeroLeftoverScratchDirectories(in: tempRoot)
    }

    // MARK: - 6. M3 (j613ap): Adapter A vs Adapter B Exact Parity

    func testAdapterAVsAdapterBExactParityOnM3WithDecoupledISPAndKernelASMedia() throws {
      let engine28Dir = try requireEngine28PythonDir()
      let stagingParent = try makePrivateDir("ab-m3-acq")
      let outA = try makePrivateDir("ab-m3-out-a")
      let outB = try makePrivateDir("ab-m3-out-b")

      let reader = ParityMockLiveFirmwareReader()
      reader.recoveryInputs = LiveRecoveryInputTree(
        wifiFiles: [
          LiveCapturedFileSource(
            relativePath: "C-4388__s-C2/j613.trx",
            data: Data("m3-j613-wifi-trx".utf8)
          ),
          LiveCapturedFileSource(
            relativePath: "C-4388__s-C2/j613.clmb",
            data: Data("m3-j613-wifi-clmb".utf8)
          ),
          LiveCapturedFileSource(
            relativePath: "C-4388__s-C2/P-j613_M-SPPR.txt",
            data: Data("ccode=AU\r\nboardrev=0x1300\r\n".utf8)
          ),
        ],
        bluetoothFiles: [
          LiveCapturedFileSource(
            relativePath: "bcm4388c2_PCIE_j613_MUR.bin",
            data: Data("m3-j613-bt-bin".utf8)
          ),
          LiveCapturedFileSource(
            relativePath: "bcm4388c2_PCIE_j613_MUR.ptb",
            data: Data("m3-j613-bt-ptb".utf8)
          ),
        ],
        cameraDaemons: [
          LiveCapturedFileSource(
            relativePath: "usr/libexec/appleh16camerad",
            data: makeISPBlob(magic: 0x1921_0106, size: 0xAD40, fill: 0x51)
              + makeISPBlob(magic: 0x1925_0306, size: 0xCBC0, fill: 0x55)
          )
        ]
      )
      reader.ipswInputs = LiveIPSWInputTree(
        fudFirmwareFiles: [
          LiveCapturedFileSource(
            relativePath: "j613/Multitouch.im4p",
            data: makeTrackpadMTFWIM4P(deviceKey: "C1FD0,0")
          )
        ],
        kernelcache: LiveCapturedFileSource(
          relativePath: "kernelcache.release.mac15",
          data: makeSyntheticKernelcache(asmediaPayload: Data(repeating: 0x83, count: 0x18000))
        )
      )
      reader.ioregSnapshots[.wlan] = try makePlist([
        [
          "IORegistryEntryName": "wlan",
          "compatible": Data("wlan-pcie,bcm4388\0".utf8),
          "vendor-id": Data([0xE4, 0x14, 0x00, 0x00]),
          "module-instance": Data("j613\0".utf8),
        ]
      ])
      reader.ioregSnapshots[.als] = try makePlist([
        [
          "IORegistryEntryName": "als",
          "IORegistryEntryChildren": [
            [
              "IORegistryEntryChildren": [
                ["IORegistryEntryChildren": [["CalibrationData": Data("ALS_CAL_M3_J613".utf8)]]]
              ]
            ]
          ],
        ]
      ])
      reader.factoryEntries = [
        LiveFactoryEntryDescriptor(name: "HmCA0003", sizeBytes: 12)
      ]
      reader.factoryBlobs = [
        "HmCA0003": Data("HMCA_M3_J613".utf8)
      ]

      let host = FirmwareHostMetadata(
        deviceClass: "j613ap",
        deviceIdentifier: "apple,j613",
        chipID: "0x8122",
        macOSVersion: "26.6.2",
        sfrVersion: "26.6.83.0.0,0",
        requiredPeripherals: [.wifi, .bluetooth, .camera, .multitouch, .asmedia, .als]
      )
      let bundle = try PrivilegedFirmwareAcquisition().acquire(
        request: FirmwareAcquisitionRequest.standard(for: host),
        reader: reader,
        stagingParentDirectory: stagingParent
      )

      let resultA = try makeAdapterA(engine28Dir: engine28Dir).parse(
        bundle: bundle, outputDirectory: outA
      )
      let resultB = try SwiftOfflineFirmwareParserAdapter().parse(
        bundle: bundle, outputDirectory: outB
      )

      let parity = try FirmwareOutputParityReport.compare(
        baselineOutputDirectory: outA,
        baselineLabel: "adapter-a-m3",
        candidateOutputDirectory: outB,
        candidateLabel: "adapter-b-m3"
      )
      XCTAssertTrue(parity.isExactMatch, "M3 Adapter A vs B diffs: \(parity.differences)")
      XCTAssertEqual(resultA.manifestTxt.sha256, resultB.manifestTxt.sha256)
      XCTAssertEqual(resultA.firmwareCPIO.sha256, resultB.firmwareCPIO.sha256)
      XCTAssertNotNil(resultB.paritySnapshot.manifestEntries["apple/isp_1925_03XX.dat"])
      XCTAssertNotNil(resultB.paritySnapshot.manifestEntries["apple/HmCA0003"])
      try assertZeroLeftoverScratchDirectories(in: tempRoot)
    }

    // MARK: - 7. MacBook Neo (j700ap): Full MT7932 + J7RP Policy + Mesa FSC2 Adapter A vs B Parity

    func testAdapterAVsAdapterBExactParityOnMacBookNeoWithFullMT7932AndJ7RPPolicy() throws {
      let engine28Dir = try requireEngine28PythonDir()
      let stagingParent = try makePrivateDir("ab-neo-full-acq")
      let outA = try makePrivateDir("ab-neo-full-out-a")
      let outB = try makePrivateDir("ab-neo-full-out-b")

      let policyTables = makeSyntheticPolicyTables()
      let wifiPatch = Data("neo-wifi-patch-blob".utf8)
      let wifiRAM = Data("neo-wifi-ram-blob".utf8)
      let pprData = Data("BLOB".utf8) + Data(repeating: 0x11, count: 408)
      let cfgData = Data(makeSyntheticIzubaConfig().utf8)
      let btBlob =
        Data(repeating: 0x01, count: 64) + Data(count: 16) + SwiftMT7932FirmwareParser.btTrailer
        + Data(count: 8)
      let ptxData = makeSyntheticPTX()

      let syntheticRadioFiles: [(String, Data)] = [
        ("sunrise/\(SwiftMT7932FirmwareParser.wifiPatch)", wifiPatch),
        ("sunrise/\(SwiftMT7932FirmwareParser.wifiRAM)", wifiRAM),
        ("sunrise/IZUBA_PPR_MT7932.bin", pprData),
        ("sunrise/IZUBA_wifi.cfg", cfgData),
        (
          "sunrise/\(SwiftMT7932PolicyCompiler.dbName)",
          policyTables[SwiftMT7932PolicyCompiler.dbName]!
        ),
        (
          "sunrise/\(SwiftMT7932PolicyCompiler.powerName)",
          policyTables[SwiftMT7932PolicyCompiler.powerName]!
        ),
        (
          "sunrise/\(SwiftMT7932PolicyCompiler.sarName)",
          policyTables[SwiftMT7932PolicyCompiler.sarName]!
        ),
        (
          "sunrise/\(SwiftMT7932PolicyCompiler.commonName)",
          policyTables[SwiftMT7932PolicyCompiler.commonName]!
        ),
        (
          "sunrise/\(SwiftMT7932PolicyCompiler.sdbName)",
          policyTables[SwiftMT7932PolicyCompiler.sdbName]!
        ),
        ("bluetooth/\(SwiftMT7932FirmwareParser.btFirmware[0])", btBlob),
        ("bluetooth/\(SwiftMT7932FirmwareParser.btFirmware[1])", btBlob),
        ("bluetooth/\(SwiftMT7932FirmwareParser.btPTX)", ptxData),
      ]
      let synthetic25G83Pins: [String: PinnedRadio25G83Pin] = Dictionary(
        uniqueKeysWithValues: syntheticRadioFiles.map { subpath, data in
          (
            subpath,
            PinnedRadio25G83Pin(
              relativeSubpath: subpath,
              sizeBytes: UInt64(data.count),
              sha256: sha256Hex(data)
            )
          )
        }
      )

      // Derive deterministic synthetic policy pins enforced identically in BOTH Adapter A & Adapter B.
      let derivedPolicies = try SwiftMT7932PolicyCompiler.derive(
        tables: policyTables,
        pins: nil,
        inputPins: nil,
        inventoryPin: nil
      )
      let policyInputPins = Dictionary(
        uniqueKeysWithValues: policyTables.map { ($0.key, sha256Hex($0.value)) }
      )
      let policyOutputPins: [String: String] = [
        "mediatek/mt7932/policy/world-XZ.bin": sha256Hex(
          derivedPolicies["mediatek/mt7932/policy/world-XZ.bin"]!
        ),
        "mediatek/mt7932/policy/US.bin": sha256Hex(
          derivedPolicies["mediatek/mt7932/policy/US.bin"]!
        ),
        "mediatek/mt7932/policy/CA.bin": sha256Hex(
          derivedPolicies["mediatek/mt7932/policy/CA.bin"]!
        ),
      ]
      let policyInventoryPin = SwiftMT7932PolicyCompiler.inventoryDigest(derivedPolicies)
      let syntheticPolicyPins = SwiftMT7932PolicyPinConfiguration(
        inputPins: policyInputPins,
        outputPins: policyOutputPins,
        inventoryPin: policyInventoryPin
      )

      let fsc2 = makeSyntheticFSC2IMG4()
      let seal = makeSyntheticSeal()
      let trust = Data("TRUST_OBJECT_PAYLOAD_NEO_FULL_MT7932".utf8)
      let trustSHA = sha256Hex(trust)
      let bwc2 = try makeSyntheticBWC2(fields: [
        ("OCA2", makeSyntheticOCA2()),
        ("WCAL", Data("BLOB".utf8) + Data(repeating: 0x22, count: 32)),
        ("BCAL", Data(repeating: 0x33, count: 64)),
      ])

      let reader = ParityMockLiveFirmwareReader()
      reader.iscPartitionBytes =
        Data(repeating: 0x00, count: 64) + fsc2 + Data(repeating: 0xFF, count: 64)
      reader.factoryEntries = [
        LiveFactoryEntryDescriptor(name: "seal-0001", sizeBytes: UInt64(seal.count)),
        LiveFactoryEntryDescriptor(
          name: "trustobject-\(trustSHA)", sizeBytes: UInt64(trust.count)
        ),
        LiveFactoryEntryDescriptor(name: "trustobject-current", sizeBytes: UInt64(trust.count)),
        LiveFactoryEntryDescriptor(name: "BWC2-0000", sizeBytes: UInt64(bwc2.count)),
        LiveFactoryEntryDescriptor(name: "MSRk-0000", sizeBytes: 16),
      ]
      reader.factoryBlobs = [
        "seal-0001": seal,
        "trustobject-\(trustSHA)": trust,
        "trustobject-current": trust,
        "BWC2-0000": bwc2,
        "MSRk-0000": Data("TOPSECRET_MSRK!!".utf8),
      ]
      reader.recoveryInputs = LiveRecoveryInputTree(
        cameraDaemons: [
          LiveCapturedFileSource(
            relativePath: "usr/libexec/appleh16camerad",
            data: makeISPBlob(magic: 0x1921_0106, size: 0xAD40, fill: 0x21)
              + makeISPBlob(magic: 0x1922_0201, size: 0xAD40, fill: 0x22)
              + makeISPBlob(magic: 0x1925_0306, size: 0xCBC0, fill: 0x25)
          )
        ]
      )
      reader.ipswInputs = LiveIPSWInputTree(
        fudFirmwareFiles: [
          LiveCapturedFileSource(
            relativePath: "j700/Multitouch.im4p",
            data: makeTrackpadMTFWIM4P(deviceKey: "C1FE0,0")
          )
        ],
        pinnedRadio25G83Files: syntheticRadioFiles.map { subpath, data in
          LiveCapturedFileSource(relativePath: subpath, data: data)
        }
      )
      reader.ioregSnapshots[.chosen] = try makePlist([
        ["mac-address-bluetooth0": Data([0x11, 0x22, 0x33, 0x44, 0x55, 0x66])]
      ])
      reader.ioregSnapshots[.exbrightLSCI] = try makePlist([
        ["IORegistryEntryName": "exbright", "LSCI": makeLSCIBlob()]
      ])
      reader.ioregSnapshots[.armIOSPI2] = try makePlist([
        [
          "IORegistryEntryName": "arm-io",
          "IORegistryEntryChildren": [["IORegistryEntryName": "spi2@385108000"]],
        ]
      ])

      let host = FirmwareHostMetadata(
        deviceClass: "j700ap",
        deviceIdentifier: "apple,j700",
        chipID: "0x8140",
        macOSVersion: "26.6.2",
        sfrVersion: "26.6.83.0.0,0",
        requiredPeripherals: [.radio, .touchID]
      )
      let acquisition = PrivilegedFirmwareAcquisition(pinned25G83RadioPins: synthetic25G83Pins)
      let bundle = try acquisition.acquire(
        request: FirmwareAcquisitionRequest.standard(for: host),
        reader: reader,
        stagingParentDirectory: stagingParent
      )

      // Test-only shim invoking the REAL Engine/overlay/src/omarchy_offline_firmware_worker.py
      // + omarchy_mt7932.py + omarchy_mt7932_policy.py + locked .28 asahi_firmware with the
      // synthetic test pins bound in-process (zero production pin weakening).
      let shimDir = try writeSyntheticPinnedWorkerShim(
        radioPins: synthetic25G83Pins,
        policyInputPins: policyInputPins,
        policyOutputPins: policyOutputPins,
        policyInventoryPin: policyInventoryPin
      )
      let overlaySrc = repoRootURL().appendingPathComponent("Engine/overlay/src", isDirectory: true)
      let adapterA = PythonOfflineFirmwareParserAdapter(
        pythonExecutableURL: findPython3URL(),
        workerModuleSearchPaths: [shimDir, overlaySrc, engine28Dir],
        timeout: 30,
        pinned25G83RadioPins: synthetic25G83Pins
      )
      let adapterB = SwiftOfflineFirmwareParserAdapter(
        pinned25G83RadioPins: synthetic25G83Pins,
        policyPinConfiguration: syntheticPolicyPins
      )

      let resultA = try adapterA.parse(bundle: bundle, outputDirectory: outA)
      let resultB = try adapterB.parse(bundle: bundle, outputDirectory: outB)

      let parity = try FirmwareOutputParityReport.compare(
        baselineOutputDirectory: outA,
        baselineLabel: "adapter-a-neo-full",
        candidateOutputDirectory: outB,
        candidateLabel: "adapter-b-neo-full"
      )
      XCTAssertTrue(parity.isExactMatch, "Neo full MT7932/J7RP diffs: \(parity.differences)")
      XCTAssertEqual(resultA.manifestTxt.sha256, resultB.manifestTxt.sha256)
      XCTAssertEqual(resultA.firmwareCPIO.sha256, resultB.firmwareCPIO.sha256)
      XCTAssertEqual(resultA.warnings, [])
      XCTAssertEqual(resultB.warnings, [])
      XCTAssertNotNil(resultB.paritySnapshot.manifestEntries["mediatek/mt7932/policy/world-XZ.bin"])
      XCTAssertNotNil(resultB.paritySnapshot.manifestEntries["mediatek/mt7932/policy/US.bin"])
      XCTAssertNotNil(resultB.paritySnapshot.manifestEntries["mediatek/j700-mt7932-bdaddr.bin"])
      XCTAssertNotNil(resultB.paritySnapshot.manifestEntries["mediatek/j700-mt7932-btcal.bin"])
      XCTAssertNotNil(resultB.paritySnapshot.manifestEntries["apple/mesacal-j700.bin"])
      XCTAssertFalse(reader.openedFactoryNames.contains("MSRk-0000"))
      try assertZeroLeftoverScratchDirectories(in: tempRoot)
    }

    // MARK: - 8. Consumer-Aligned Verifier & Manifest Ceiling Tests (B3)

    func testOutputVerifierAndManifestEnforceConsumerAlignedArtifactCeilings() throws {
      XCTAssertEqual(
        FirmwareOutputContractVerifier.defaultMaxVendorArchiveBytes, 256 * 1_024 * 1_024)
      XCTAssertEqual(FirmwareOutputContractVerifier.defaultMaxManifestTxtBytes, 1 * 1_024 * 1_024)
      XCTAssertEqual(FirmwareOutputContractVerifier.defaultMaxASMediaBytes, 16 * 1_024 * 1_024)
      XCTAssertEqual(
        FirmwareOutputContractVerifier.defaultMaxFallbackArchiveBytes, 512 * 1_024 * 1_024
      )
      XCTAssertEqual(FirmwareAcquisitionManifest.maxBluetoothFileBytes, 64 * 1_024 * 1_024)
      XCTAssertEqual(FirmwareAcquisitionManifest.maxASMediaFileBytes, 16 * 1_024 * 1_024)

      let host = FirmwareHostMetadata(
        deviceClass: "j314sap",
        deviceIdentifier: "apple,j314s",
        chipID: "0x6000",
        macOSVersion: "26.6.2",
        sfrVersion: "26.6.83.0.0,0"
      )

      // Bluetooth file > 64 MiB rejected identically to SwiftBluetoothFirmwareParser ceiling.
      let oversizedBT = FirmwareAcquisitionManifest(
        host: host,
        recoveryInputs: RecoveryInputsCaptureSection(
          bluetoothFiles: [
            FirmwareCapturedFile(
              relativePath: "recovery_inputs/bluetooth/bcm4387c2_PCIE_j314s_USI.bin",
              sizeBytes: FirmwareAcquisitionManifest.maxBluetoothFileBytes + 1,
              sha256: String(repeating: "a", count: 64),
              category: .recoveryInput
            )
          ]
        )
      )
      XCTAssertThrowsError(try oversizedBT.validateStructure()) { error in
        guard
          case .categoryByteLimitExceeded(
            category: .recoveryInput,
            bytes: FirmwareAcquisitionManifest.maxBluetoothFileBytes + 1,
            limit: FirmwareAcquisitionManifest.maxBluetoothFileBytes
          ) = error as? FirmwareAcquisitionManifestError
        else {
          return XCTFail("expected 64 MiB Bluetooth ceiling rejection, got \(error)")
        }
      }

      // Wi-Fi file > 64 MiB rejected identically to SwiftWiFiFirmwareParser ceiling
      // across BOTH recovery_inputs/wifi and installed_system_wifi.
      let oversizedRecoveryWiFi = FirmwareAcquisitionManifest(
        host: host,
        recoveryInputs: RecoveryInputsCaptureSection(
          wifiFiles: [
            FirmwareCapturedFile(
              relativePath: "recovery_inputs/wifi/C-4387__s-C2/j314s.trx",
              sizeBytes: FirmwareAcquisitionManifest.maxPeripheralFileBytes + 1,
              sha256: String(repeating: "c", count: 64),
              category: .recoveryInput
            )
          ]
        )
      )
      XCTAssertThrowsError(try oversizedRecoveryWiFi.validateStructure()) { error in
        guard
          case .categoryByteLimitExceeded(
            category: .recoveryInput,
            bytes: FirmwareAcquisitionManifest.maxPeripheralFileBytes + 1,
            limit: FirmwareAcquisitionManifest.maxPeripheralFileBytes
          ) = error as? FirmwareAcquisitionManifestError
        else {
          return XCTFail("expected 64 MiB Recovery Wi-Fi ceiling rejection, got \(error)")
        }
      }

      let oversizedSystemWiFi = FirmwareAcquisitionManifest(
        host: host,
        installedSystemWiFi: InstalledSystemWiFiCaptureSection(
          sourceVolumeReadOnly: true,
          files: [
            FirmwareCapturedFile(
              relativePath: "installed_system_wifi/C-4387__s-C2/j314s.trx",
              sizeBytes: FirmwareAcquisitionManifest.maxPeripheralFileBytes + 1,
              sha256: String(repeating: "d", count: 64),
              category: .installedSystemWiFi
            )
          ]
        )
      )
      XCTAssertThrowsError(try oversizedSystemWiFi.validateStructure()) { error in
        guard
          case .categoryByteLimitExceeded(
            category: .installedSystemWiFi,
            bytes: FirmwareAcquisitionManifest.maxPeripheralFileBytes + 1,
            limit: FirmwareAcquisitionManifest.maxPeripheralFileBytes
          ) = error as? FirmwareAcquisitionManifestError
        else {
          return XCTFail("expected 64 MiB Installed-System Wi-Fi ceiling rejection, got \(error)")
        }
      }

      // ASMedia recovery file > 16 MiB rejected identically to BootAndRecoveryStager ceiling.
      let oversizedASMedia = FirmwareAcquisitionManifest(
        host: host,
        recoveryInputs: RecoveryInputsCaptureSection(
          asmediaFiles: [
            FirmwareCapturedFile(
              relativePath: "recovery_inputs/asmedia/asm2214a-apple.bin",
              sizeBytes: FirmwareAcquisitionManifest.maxASMediaFileBytes + 1,
              sha256: String(repeating: "b", count: 64),
              category: .recoveryInput
            )
          ]
        )
      )
      XCTAssertThrowsError(try oversizedASMedia.validateStructure()) { error in
        guard
          case .categoryByteLimitExceeded(
            category: .recoveryInput,
            bytes: FirmwareAcquisitionManifest.maxASMediaFileBytes + 1,
            limit: FirmwareAcquisitionManifest.maxASMediaFileBytes
          ) = error as? FirmwareAcquisitionManifestError
        else {
          return XCTFail("expected 16 MiB ASMedia ceiling rejection, got \(error)")
        }
      }

      // FirmwareOutputContractVerifier rejects manifest.txt > 1 MiB (matching BootAndRecoveryStager).
      let outDir = try makePrivateDir("ab-ceil-manifest")
      let vendorDir = outDir.appendingPathComponent("vendorfw", isDirectory: true)
      let asahiDir = outDir.appendingPathComponent("asahi", isDirectory: true)
      for dir in [vendorDir, asahiDir] {
        try FileManager.default.createDirectory(
          at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700]
        )
        _ = chmod(dir.path, 0o700)
      }
      var builder = SwiftFirmwareArchiveBuilder()
      try builder.addFile(
        name: "apple/dummy.bin",
        file: SwiftFirmwareFile(name: "apple/dummy.bin", data: Data("ok".utf8))
      )
      let artifacts = try builder.buildVendorArtifacts()
      let fallbackGz = try SwiftFirmwareArchiveBuilder.buildFallbackArchive(entries: [
        SwiftFallbackArchiveEntry(path: "apple/dummy.bin", data: Data("ok".utf8), mode: 0o644)
      ])
      let oversizedManifest = Data(
        repeating: UInt8(ascii: "a"),
        count: Int(FirmwareOutputContractVerifier.defaultMaxManifestTxtBytes) + 1
      )
      for (url, data) in [
        (vendorDir.appendingPathComponent("firmware.tar"), artifacts.firmwareTar),
        (vendorDir.appendingPathComponent("firmware.cpio"), artifacts.firmwareCpio),
        (vendorDir.appendingPathComponent("manifest.txt"), oversizedManifest),
        (asahiDir.appendingPathComponent("all_firmware.tar.gz"), fallbackGz),
      ] {
        try data.write(to: url)
        _ = chmod(url.path, 0o600)
      }
      XCTAssertThrowsError(try FirmwareOutputContractVerifier.verify(outputDirectory: outDir)) {
        error in
        XCTAssertEqual(
          error as? FirmwareOutputContractError,
          .invalidArtifactFile("vendorfw/manifest.txt")
        )
      }
    }

    // MARK: - 9. Fallback Archive Hardlink Deduplication & A/B Parity

    func testFallbackArchiveDeduplicatesIdenticalPayloadsViaHardlinksInAdapterAAndB() throws {
      let engine28Dir = try requireEngine28PythonDir()
      let stagingParent = try makePrivateDir("ab-fallback-hardlink-acq")
      let outA = try makePrivateDir("ab-fallback-hardlink-out-a")
      let outB = try makePrivateDir("ab-fallback-hardlink-out-b")

      // Shared 1 MiB blob across 4 Wi-Fi alias files + duplicate FUD .im4p files.
      let sharedWiFiBlob = Data(repeating: 0xAB, count: 1 * 1_024 * 1_024)
      let uniqueCLMB = Data("m1-clmb-data".utf8)
      let uniqueNVRAM = Data("ccode=AU\r\nboardrev=0x1100\r\n".utf8)
      let sharedFUD = makeTrackpadMTFWIM4P(deviceKey: "C1FD0,0")

      let reader = ParityMockLiveFirmwareReader()
      reader.recoveryInputs = LiveRecoveryInputTree(
        wifiFiles: [
          LiveCapturedFileSource(relativePath: "C-4378__s-B1/alpha.trx", data: sharedWiFiBlob),
          LiveCapturedFileSource(relativePath: "C-4378__s-B1/beta.trx", data: sharedWiFiBlob),
          LiveCapturedFileSource(relativePath: "C-4378__s-B1/delta.trx", data: sharedWiFiBlob),
          LiveCapturedFileSource(relativePath: "C-4378__s-B1/gamma.trx", data: sharedWiFiBlob),
          LiveCapturedFileSource(relativePath: "C-4378__s-B1/alpha.clmb", data: uniqueCLMB),
          LiveCapturedFileSource(
            relativePath: "C-4378__s-B1/P-alpha_M-HRPN.txt",
            data: uniqueNVRAM
          ),
        ],
        bluetoothFiles: [
          LiveCapturedFileSource(
            relativePath: "bcm4378b1_PCIE_j314s_USI.bin", data: Data("bt-bin".utf8)),
          LiveCapturedFileSource(
            relativePath: "bcm4378b1_PCIE_j314s_USI.ptb", data: Data("bt-ptb".utf8)),
        ],
        cameraDaemons: [
          LiveCapturedFileSource(
            relativePath: "usr/sbin/appleh13camerad",
            data: makeISPBlob(magic: 0x1921_0106, size: 0xAD40, fill: 0x31)
          )
        ]
      )
      reader.ipswInputs = LiveIPSWInputTree(
        fudFirmwareFiles: [
          LiveCapturedFileSource(relativePath: "Firmware/J314_Multitouch.im4p", data: sharedFUD),
          LiveCapturedFileSource(relativePath: "j314s/Multitouch.im4p", data: sharedFUD),
        ]
      )
      reader.ioregSnapshots[.wlan] = try makePlist([
        [
          "IORegistryEntryName": "wlan",
          "compatible": Data("wlan-pcie,bcm4378\0".utf8),
          "vendor-id": Data([0xE4, 0x14, 0x00, 0x00]),
          "module-instance": Data("alpha\0".utf8),
        ]
      ])
      reader.ioregSnapshots[.als] = try makePlist([
        [
          "IORegistryEntryName": "als",
          "IORegistryEntryChildren": [
            [
              "IORegistryEntryChildren": [
                ["IORegistryEntryChildren": [["CalibrationData": Data("ALS_CAL_HL".utf8)]]]
              ]
            ]
          ],
        ]
      ])

      let host = FirmwareHostMetadata(
        deviceClass: "j314sap",
        deviceIdentifier: "apple,j314s",
        chipID: "0x6000",
        macOSVersion: "26.6.2",
        sfrVersion: "26.6.83.0.0,0",
        requiredPeripherals: [.wifi, .bluetooth, .camera, .multitouch, .als]
      )
      let bundle = try PrivilegedFirmwareAcquisition().acquire(
        request: FirmwareAcquisitionRequest.standard(for: host),
        reader: reader,
        stagingParentDirectory: stagingParent
      )

      let resultA = try makeAdapterA(engine28Dir: engine28Dir).parse(
        bundle: bundle, outputDirectory: outA
      )
      let resultB = try SwiftOfflineFirmwareParserAdapter().parse(
        bundle: bundle, outputDirectory: outB
      )

      let parity = try FirmwareOutputParityReport.compare(
        baselineOutputDirectory: outA,
        baselineLabel: "adapter-a-fallback-hardlink",
        candidateOutputDirectory: outB,
        candidateLabel: "adapter-b-fallback-hardlink"
      )
      XCTAssertTrue(parity.isExactMatch, "Fallback hardlink A/B diffs: \(parity.differences)")

      // Confirm Wi-Fi duplicates share a single canonical regular entry.
      let entries = resultB.paritySnapshot.fallbackArchiveEntries
      let canonicalWiFi = "firmware/wifi/C-4378__s-B1/alpha.trx"
      XCTAssertEqual(entries[canonicalWiFi]?.kind, .regularFile)
      XCTAssertEqual(entries[canonicalWiFi]?.sizeBytes, UInt64(sharedWiFiBlob.count))
      for dup in [
        "firmware/wifi/C-4378__s-B1/beta.trx",
        "firmware/wifi/C-4378__s-B1/delta.trx",
        "firmware/wifi/C-4378__s-B1/gamma.trx",
      ] {
        XCTAssertEqual(entries[dup]?.kind, .hardlink, "\(dup) should be a hardlink")
        XCTAssertEqual(entries[dup]?.linkTarget, canonicalWiFi)
        XCTAssertEqual(entries[dup]?.sizeBytes, 0)
      }

      // Confirm duplicated FUD .im4p shares a single canonical regular entry.
      let canonicalFUD = "fud_firmware/Firmware/J314_Multitouch.im4p"
      let dupFUD = "fud_firmware/j314s/Multitouch.im4p"
      XCTAssertEqual(entries[canonicalFUD]?.kind, .regularFile)
      XCTAssertEqual(entries[dupFUD]?.kind, .hardlink)
      XCTAssertEqual(entries[dupFUD]?.linkTarget, canonicalFUD)
      XCTAssertEqual(entries[dupFUD]?.sizeBytes, 0)

      // Confirm Adapter A emitted the exact same hardlink structure and decompressed size
      // is far below the naive 4 MiB+ duplicated payload size.
      let gzB = try Data(contentsOf: outB.appendingPathComponent("asahi/all_firmware.tar.gz"))
      let rawTarB = try FirmwareOutputContractVerifier.gunzipVerified(
        gzB,
        maxDecompressedBytes: FirmwareOutputContractVerifier.defaultMaxFallbackDecompressedBytes
      )
      XCTAssertLessThan(rawTarB.count, 2 * 1_024 * 1_024)
      XCTAssertEqual(
        resultA.paritySnapshot.fallbackArchiveEntries[dupFUD]?.linkTarget,
        canonicalFUD
      )
      try assertZeroLeftoverScratchDirectories(in: tempRoot)
    }

    func testWiFiAliasMetadataParityInAdapterAAndB() throws {
      let engine28Dir = try requireEngine28PythonDir()
      let stagingParent = try makePrivateDir("ab-wifi-alias-acq")
      let outA = try makePrivateDir("ab-wifi-alias-out-a")
      let outB = try makePrivateDir("ab-wifi-alias-out-b")

      let sharedWiFiBlob = Data(repeating: 0xCD, count: 256 * 1_024)
      let reader = ParityMockLiveFirmwareReader()
      reader.recoveryInputs = LiveRecoveryInputTree(
        wifiFiles: [
          LiveCapturedFileSource(
            relativePath: "C-4388__s-C2/aruba.clmb",
            data: Data("aruba-clmb".utf8)
          ),
          LiveCapturedFileSource(
            relativePath: "C-4388__s-C2/P-aruba_M-SPPR.txt",
            data: Data("ccode=AU\r\n".utf8)
          ),
        ],
        wifiAliases: [
          "C-4388__s-C2/aruba.trx": "paradise.trx"
        ],
        bluetoothFiles: [
          LiveCapturedFileSource(
            relativePath: "bcm4388c2_PCIE_j715_USI.bin", data: Data("bt-bin".utf8)),
          LiveCapturedFileSource(
            relativePath: "bcm4388c2_PCIE_j715_USI.ptb", data: Data("bt-ptb".utf8)),
        ],
        cameraDaemons: [
          LiveCapturedFileSource(
            relativePath: "usr/sbin/appleh13camerad",
            data: makeISPBlob(magic: 0x1921_0106, size: 0xAD40, fill: 0x41)
          )
        ]
      )
      reader.installedSystemWiFi = LiveInstalledSystemWiFiTree(
        sourceVolumeReadOnly: true,
        files: [
          LiveCapturedFileSource(
            relativePath: "C-4388__s-C2/guam.trx",
            data: sharedWiFiBlob
          ),
          LiveCapturedFileSource(
            relativePath: "C-4388__s-C2/j715.clmb",
            data: Data("j715-clmb".utf8)
          ),
          LiveCapturedFileSource(
            relativePath: "C-4388__s-C2/P-j715_M-SPPR.txt",
            data: Data("macaddr=00:11:22:33:44:55\r\nccode=AU\r\n".utf8)
          ),
        ],
        wifiAliases: [
          "C-4388__s-C2/j715.trx": "guam.trx",
          "C-4388__s-C2/hostomel.trx": "j715.trx",
          "C-4388__s-C2/dangling.trx": "missing.trx",
        ]
      )
      reader.ioregSnapshots[.wlan] = try makePlist([
        [
          "IORegistryEntryName": "wlan",
          "compatible": Data("wlan-pcie,bcm4388\0".utf8),
          "vendor-id": Data([0xE4, 0x14, 0x00, 0x00]),
          "module-instance": Data("j715\0".utf8),
        ]
      ])
      reader.ioregSnapshots[.als] = try makePlist([
        [
          "IORegistryEntryName": "als",
          "IORegistryEntryChildren": [
            [
              "IORegistryEntryChildren": [
                ["IORegistryEntryChildren": [["CalibrationData": Data("ALS_CAL_WA".utf8)]]]
              ]
            ]
          ],
        ]
      ])

      let host = FirmwareHostMetadata(
        deviceClass: "j715ap",
        deviceIdentifier: "apple,j715",
        chipID: "0x6041",
        macOSVersion: "27.2",
        sfrVersion: "26.6.83.0.0,0",
        requiredPeripherals: [.wifi, .bluetooth, .camera, .als]
      )
      let bundle = try PrivilegedFirmwareAcquisition().acquire(
        request: FirmwareAcquisitionRequest.standard(for: host),
        reader: reader,
        stagingParentDirectory: stagingParent
      )

      let resultA = try makeAdapterA(engine28Dir: engine28Dir).parse(
        bundle: bundle, outputDirectory: outA
      )
      let resultB = try SwiftOfflineFirmwareParserAdapter().parse(
        bundle: bundle, outputDirectory: outB
      )

      let parity = try FirmwareOutputParityReport.compare(
        baselineOutputDirectory: outA,
        baselineLabel: "adapter-a-wifi-alias",
        candidateOutputDirectory: outB,
        candidateLabel: "adapter-b-wifi-alias"
      )
      XCTAssertTrue(parity.isExactMatch, "Wi-Fi alias A/B diffs: \(parity.differences)")

      // Verify alias-resolved binary landed in vendorfw and hardlinked in all_firmware.tar.gz.
      XCTAssertNotNil(
        resultB.paritySnapshot.manifestEntries["brcm/brcmfmac4388c2-pcie.apple,j715.bin"]
      )
      // Verify Swift parser enforces independent file/alias caps (1 regular + 8,192 aliases allowed),
      // skips non-regular directory alias targets to match omarchy_wifi.py, and caches target bytes.
      let boundaryDir = try makePrivateDir("swift-wifi-alias-boundary")
      let bSub = boundaryDir.appendingPathComponent("C-4388__s-C2", isDirectory: true)
      try FileManager.default.createDirectory(at: bSub, withIntermediateDirectories: true)
      try FileManager.default.createDirectory(
        at: bSub.appendingPathComponent("subdir", isDirectory: true),
        withIntermediateDirectories: true
      )
      try Data("guam-bin".utf8).write(to: bSub.appendingPathComponent("guam.trx"))
      var boundaryAliases = Dictionary(
        uniqueKeysWithValues: (0..<FirmwareCaptureLimits.default.maxWiFiAliasCount).map { i in
          ("C-4388__s-C2/a\(i).trx", "guam.trx")
        }
      )
      XCTAssertNoThrow(
        try SwiftWiFiFirmwareParser.collect(
          from: boundaryDir,
          skipUpstreamC2: false,
          aliases: boundaryAliases,
          maxFiles: FirmwareCaptureLimits.default.maxFileCount,
          maxAliases: FirmwareCaptureLimits.default.maxWiFiAliasCount
        )
      )
      boundaryAliases["C-4388__s-C2/overflow.trx"] = "guam.trx"
      XCTAssertThrowsError(
        try SwiftWiFiFirmwareParser.collect(
          from: boundaryDir,
          skipUpstreamC2: false,
          aliases: boundaryAliases,
          maxFiles: FirmwareCaptureLimits.default.maxFileCount,
          maxAliases: FirmwareCaptureLimits.default.maxWiFiAliasCount
        )
      )
      let nonRegCollected = try SwiftWiFiFirmwareParser.collect(
        from: boundaryDir,
        skipUpstreamC2: false,
        aliases: ["C-4388__s-C2/diralias.trx": "subdir"],
        maxFiles: FirmwareCaptureLimits.default.maxFileCount,
        maxAliases: FirmwareCaptureLimits.default.maxWiFiAliasCount
      )
      XCTAssertFalse(
        nonRegCollected.contains(where: { $0.0.contains("diralias") })
      )
      let fallback = resultB.paritySnapshot.fallbackArchiveEntries
      XCTAssertEqual(fallback["firmware/wifi/C-4388__s-C2/guam.trx"]?.kind, .regularFile)
      XCTAssertEqual(fallback["firmware/wifi/C-4388__s-C2/j715.trx"]?.kind, .hardlink)
      XCTAssertEqual(
        fallback["firmware/wifi/C-4388__s-C2/j715.trx"]?.linkTarget,
        "firmware/wifi/C-4388__s-C2/guam.trx"
      )
      XCTAssertEqual(fallback["firmware/wifi/C-4388__s-C2/hostomel.trx"]?.kind, .hardlink)
      XCTAssertEqual(
        fallback["firmware/wifi/C-4388__s-C2/hostomel.trx"]?.linkTarget,
        "firmware/wifi/C-4388__s-C2/guam.trx"
      )
      XCTAssertNil(fallback["firmware/wifi/C-4388__s-C2/dangling.trx"])
      XCTAssertEqual(
        resultA.paritySnapshot.fallbackArchiveEntries["firmware/wifi/C-4388__s-C2/hostomel.trx"]?
          .linkTarget,
        "firmware/wifi/C-4388__s-C2/guam.trx"
      )
      try assertZeroLeftoverScratchDirectories(in: tempRoot)
    }

    // MARK: - Synthetic Multi-Device & Neo MT7932/J7RP Test Fixture Helpers

    private func makeMultiDeviceMTFWIM4P(deviceKeys: [String]) -> Data {
      let initB64 = Data([0xAA, 0xBB, 0xCC, 0xDD, 0xEE]).base64EncodedString()
      let body = deviceKeys.map { key -> String in
        if key.hasPrefix("C1FB") {
          return "<key>\(key)</key><array>"
            + "<dict><key>Type</key><string>Config</string>"
            + "<key>Config</key><dict><key>SPI Config</key><dict>"
            + "<key>Init Payload</key><data>\(initB64)</data>"
            + "</dict></dict></dict></array>"
        }
        return "<key>\(key)</key><array>"
          + "<dict><key>Type</key><string>Config</string>"
          + "<key>Config</key><dict><key>Interface Config</key><array>"
          + "<dict><key>bInterfaceNumber</key><integer>0</integer></dict>"
          + "</array></dict></dict></array>"
      }.joined()
      return makeIM4P(name: "mtfw", payload: Data("<dict>\(body)</dict>".utf8))
    }

    private func makeSyntheticBWC2(fields: [(String, Data)]) throws -> Data {
      var setItems: [Data] = []
      for (name, blob) in fields {
        let reversedTag = Data(name.utf8.reversed())
        let fieldSeq = ASN1DEREncoder.encodeSequence([
          ASN1DEREncoder.encode(tag: 0x02, content: reversedTag),
          try ASN1DEREncoder.encodeIA5String("."),
          ASN1DEREncoder.encodeOctetString(blob),
        ])
        setItems.append(fieldSeq)
      }
      let keyed = ASN1DEREncoder.encode(
        tagBytes: Data([0xFF, 0x85, 0x9A, 0xC1, 0x82, 0x59]),
        content: ASN1DEREncoder.encodeSet(setItems)
      )
      let payload = ASN1DEREncoder.encodeSequence([
        ASN1DEREncoder.encode(tag: 0x02, content: Data("2CWB".utf8)),
        ASN1DEREncoder.encode(tag: 0x02, content: Data([0x03, 0x00, 0x03, 0x00])),
        keyed,
      ])
      let im4p = makeIM4P(name: "BWC2", payload: payload, desc: "1.0")
      return ASN1DEREncoder.encodeSequence([
        ASN1DEREncoder.encode(tag: 0x16, content: Data("IMG4".utf8)),
        im4p,
      ])
    }

    private func makeSyntheticOCA2() -> Data {
      let entries: [(UInt16, Data)] = [
        (0x1001, Data(repeating: 0x61, count: 20)),
        (0x2001, Data(repeating: 0x62, count: 30)),
      ]
      let end = 16 + 20 * entries.count
      var records = Data()
      var bodies = Data()
      var offset = end
      for (kind, body) in entries {
        let length = 8 + body.count
        var chunk = Data()
        appendBigEndianUInt16(kind, to: &chunk)
        appendBigEndianUInt16(12, to: &chunk)
        appendBigEndianUInt32(UInt32(length), to: &chunk)
        chunk.append(body)
        let sum = chunk.reduce(UInt32(0)) { $0 &+ UInt32($1) }
        appendBigEndianUInt16(kind, to: &records)
        appendBigEndianUInt16(12, to: &records)
        appendBigEndianUInt32(UInt32(offset), to: &records)
        appendBigEndianUInt32(UInt32(length), to: &records)
        appendBigEndianUInt32(sum, to: &records)
        records.append(Data(count: 4))
        bodies.append(chunk)
        offset += length
      }
      var out = Data("BLOB".utf8)
      appendBigEndianUInt32(UInt32(end), to: &out)
      appendBigEndianUInt16(12, to: &out)
      appendBigEndianUInt16(UInt16(entries.count), to: &out)
      out.append(Data(count: 4))
      out.append(records)
      out.append(bodies)
      return out
    }

    private func makeSyntheticPTX() -> Data {
      let sections: [(UInt32, Data)] = [
        (0x101, Data(repeating: 0x70, count: 14)),
        (0x201, Data(repeating: 0x71, count: 44)),
        (0x301, Data(repeating: 0x72, count: 44)),
        (0x401, Data()),
      ]
      var records = Data()
      var bodies = Data()
      var offset: UInt32 = 96
      for (kind, body) in sections {
        let sum = body.reduce(UInt32(0)) { $0 &+ UInt32($1) }
        appendLittleEndianUInt32(kind, to: &records)
        appendLittleEndianUInt32(offset, to: &records)
        appendLittleEndianUInt32(UInt32(body.count), to: &records)
        appendLittleEndianUInt32(sum, to: &records)
        appendLittleEndianUInt32(0, to: &records)
        bodies.append(body)
        offset += UInt32(body.count)
      }
      var out = Data("BLOB".utf8)
      appendLittleEndianUInt32(96, to: &out)
      appendLittleEndianUInt16(1, to: &out)
      appendLittleEndianUInt16(4, to: &out)
      appendLittleEndianUInt32(0, to: &out)
      out.append(records)
      out.append(bodies)
      return out
    }

    private func makeSyntheticIzubaConfig() -> String {
      let keys = ["Sta5gBw", "DisRoaming"] + (0..<62).map { "Key\($0)" }
      var lines = ["# Synthetic IZUBA config", ""]
      for (idx, key) in keys.enumerated() {
        lines.append("\(key) \(idx % 3)")
      }
      return lines.joined(separator: "\n") + "\n"
    }

    private func makeSyntheticPolicyTables() -> [String: Data] {
      let countries = ["XZ", "US", "CA", "GB", "KR", "AU", "JP", "IN"]

      var powerParts = [
        SwiftMT7932PolicyCompiler.pinnedVersion[SwiftMT7932PolicyCompiler.powerName]!,
        "<Ver:03>",
      ]
      for (cIdx, country) in countries.enumerated() {
        var block = ["[\(country)]"]
        for name in SwiftMT7932PolicyCompiler.groups {
          let cols = SwiftMT7932PolicyCompiler.powerColumns[name]!
          block.append("<\(name), \(cols.joined(separator: ", "))>")
          let baseVal = 20 + cIdx
          let plainVals = (0..<cols.count).map { idx -> String in
            idx == 0 ? String(baseVal + 14) : String(baseVal)
          }
          for ch in ["ch001", "ch014", "ch036", "ch038", "ch040", "ch042", "ch050"] {
            block.append("\(ch),\(plainVals.joined(separator: ","))")
          }
          if name == "ofdm" {
            block.append(
              "ch038-cdd,\(Array(repeating: "18", count: cols.count).joined(separator: ","))"
            )
            block.append(
              "ch042-038,\(Array(repeating: "17", count: cols.count).joined(separator: ","))"
            )
            block.append(
              "ch042-038-cdd,\(Array(repeating: "16", count: cols.count).joined(separator: ","))"
            )
            block.append(
              "ch050-038,\(Array(repeating: "15", count: cols.count).joined(separator: ","))"
            )
            block.append(
              "ch050-038-cdd,\(Array(repeating: "14", count: cols.count).joined(separator: ","))"
            )
            block.append(
              "ch050-042,\(Array(repeating: "Y", count: cols.count).joined(separator: ","))"
            )
          } else if name == "vht20" || name == "ru242" {
            block.append(
              "ch042-038,\(Array(repeating: "19", count: cols.count).joined(separator: ","))"
            )
          }
          block.append("</\(name)>")
        }
        powerParts.append(block.joined(separator: "\r\n"))
      }
      let powerText = powerParts.joined(separator: "\r\n") + "\r\n"

      var sarParts = [
        SwiftMT7932PolicyCompiler.pinnedVersion[SwiftMT7932PolicyCompiler.sarName]!,
        "<Ver:01>",
      ]
      let sarCols = SwiftMT7932PolicyCompiler.sarColumns
      for (cIdx, country) in countries.enumerated() {
        var block = ["[\(country)]", "<tab, \(sarCols.joined(separator: ", "))>"]
        for sub in 1...20 {
          block.append("subband\(sub),\(cIdx + 1),\(cIdx + 2),\(cIdx + 3),\(cIdx + 4)")
        }
        block.append("</tab>")
        sarParts.append(block.joined(separator: "\r\n"))
      }
      let sarText = sarParts.joined(separator: "\r\n") + "\r\n"

      var commonParts = [
        SwiftMT7932PolicyCompiler.pinnedVersion[SwiftMT7932PolicyCompiler.commonName]!
      ]
      for (cIdx, country) in countries.enumerated() {
        commonParts.append(
          "[\(country)]\r\n<common_path_backoff, backoff>\r\nch001,\(cIdx)\r\nch013,-2\r\n</common_path_backoff>"
        )
      }
      let commonText = commonParts.joined(separator: "\r\n") + "\r\n"

      func makeDBBlock(name: String, count: Int, rows: [(String, String)]) -> String {
        let header = "<\(name),\((0..<count).map { "c\($0)" }.joined(separator: ","))>"
        var lines = [header]
        for (label, field75) in rows {
          var cells = Array(repeating: "1", count: count)
          cells[75] = field75
          lines.append("\(label),\(cells.joined(separator: ",")),")
        }
        lines.append("</end>")
        return lines.joined(separator: "\r\n")
      }
      let twoGRows: [(String, String)] = [
        ("XZ", "0"), ("US", "1"), ("CA", "1"), ("GB", "1"),
        ("KR", "1"), ("AU", "1"), ("JP", "1"), ("IN", "1"),
      ]
      let sixGRows: [(String, String)] = [("AU", "3/1/2")]
      let dbText =
        [
          SwiftMT7932PolicyCompiler.pinnedVersion[SwiftMT7932PolicyCompiler.dbName]!,
          makeDBBlock(name: "2gCC", count: 76, rows: twoGRows),
          makeDBBlock(name: "6gCC", count: 116, rows: sixGRows),
        ].joined(separator: "\r\n") + "\r\n"

      var sdbLines = [
        SwiftMT7932PolicyCompiler.pinnedVersion[SwiftMT7932PolicyCompiler.sdbName]!,
        "<sdb, \(SwiftMT7932PolicyCompiler.sdbColumns.joined(separator: ", "))>",
      ]
      for sub in 1...17 {
        let row = (0..<12).map { $0 == 0 ? "x" : String((sub + $0) % 10) }.joined(separator: ",")
        sdbLines.append("subband\(sub),\(row)")
      }
      sdbLines.append("</sdb>")
      let sdbText = sdbLines.joined(separator: "\r\n") + "\r\n"

      return [
        SwiftMT7932PolicyCompiler.powerName: Data(powerText.utf8),
        SwiftMT7932PolicyCompiler.sarName: Data(sarText.utf8),
        SwiftMT7932PolicyCompiler.commonName: Data(commonText.utf8),
        SwiftMT7932PolicyCompiler.dbName: Data(dbText.utf8),
        SwiftMT7932PolicyCompiler.sdbName: Data(sdbText.utf8),
      ]
    }

    private func writeSyntheticPinnedWorkerShim(
      radioPins: [String: PinnedRadio25G83Pin],
      policyInputPins: [String: String],
      policyOutputPins: [String: String],
      policyInventoryPin: String
    ) throws -> URL {
      let shimDir = try makePrivateDir("ab-neo-worker-shim-\(UUID().uuidString.prefix(8))")
      let realWorkerPath = repoRootURL().appendingPathComponent(
        "Engine/overlay/src/omarchy_offline_firmware_worker.py"
      ).path
      let radioPinsJSON = String(
        decoding: try JSONSerialization.data(
          withJSONObject: Dictionary(
            uniqueKeysWithValues: radioPins.map { ($0.key, [$0.value.sizeBytes, $0.value.sha256]) }
          ),
          options: [.sortedKeys]
        ),
        as: UTF8.self
      )
      let policyPinsJSON = String(
        decoding: try JSONSerialization.data(
          withJSONObject: [
            "input": policyInputPins,
            "output": policyOutputPins,
            "inventory": policyInventoryPin,
          ],
          options: [.sortedKeys]
        ),
        as: UTF8.self
      )
      let script = """
        import importlib.util
        import json
        import sys
        import omarchy_mt7932_policy

        spec = importlib.util.spec_from_file_location(
            "_real_omarchy_offline_firmware_worker", \(String(reflecting: realWorkerPath))
        )
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)

        radio_pins = {k: (int(v[0]), v[1]) for k, v in json.loads(\(String(reflecting: radioPinsJSON))).items()}
        policy_pins = json.loads(\(String(reflecting: policyPinsJSON)))

        _orig_execute = mod.execute_offline_parse
        def _execute_with_synthetic_pins(bundle_dir, output_dir, **kwargs):
            kwargs.setdefault("pinned_25g83_pins", radio_pins)
            return _orig_execute(bundle_dir, output_dir, **kwargs)
        mod.execute_offline_parse = _execute_with_synthetic_pins

        _orig_derive = omarchy_mt7932_policy.derive
        def _derive_with_synthetic_pins(tables):
            return _orig_derive(
                tables,
                pins=policy_pins["output"],
                input_pins=policy_pins["input"],
                inventory_pin=policy_pins["inventory"],
            )
        omarchy_mt7932_policy.derive = _derive_with_synthetic_pins

        if __name__ == "__main__":
            raise SystemExit(mod.main())
        """
      let shimFile = shimDir.appendingPathComponent("omarchy_offline_firmware_worker.py")
      try script.write(to: shimFile, atomically: true, encoding: .utf8)
      return shimDir
    }
  }

  // MARK: - Local Mock Live Host Reader

  private final class ParityMockLiveFirmwareReader: LiveFirmwareInputReading, @unchecked Sendable {
    var ioregSnapshots: [IORegSnapshotKind: Data] = [:]
    var iscPartitionBytes: Data?
    var factoryEntries: [LiveFactoryEntryDescriptor] = []
    var factoryBlobs: [String: Data] = [:]
    var recoveryInputs = LiveRecoveryInputTree()
    var ipswInputs = LiveIPSWInputTree()
    var installedSystemWiFi: LiveInstalledSystemWiFiTree?
    var openedFactoryNames: [String] = []

    func readISCPartitionImage(maxBytes: UInt64) throws -> Data? {
      guard let data = iscPartitionBytes else { return nil }
      guard UInt64(data.count) <= maxBytes else {
        throw FirmwareAcquisitionManifestError.totalByteLimitExceeded(
          bytes: UInt64(data.count),
          limit: maxBytes
        )
      }
      return data
    }

    func listFactoryDataEntries() throws -> [LiveFactoryEntryDescriptor] {
      factoryEntries
    }

    func readFactoryDataEntry(named name: String, maxBytes: UInt64) throws -> Data {
      openedFactoryNames.append(name)
      guard let data = factoryBlobs[name] else {
        throw PrivilegedFirmwareAcquisitionError.emptyInput(name)
      }
      guard UInt64(data.count) <= maxBytes else {
        throw FirmwareAcquisitionManifestError.categoryByteLimitExceeded(
          category: .iscFactory,
          bytes: UInt64(data.count),
          limit: maxBytes
        )
      }
      return data
    }

    func readIORegSnapshot(_ kind: IORegSnapshotKind, maxBytes: UInt64) throws -> Data? {
      ioregSnapshots[kind]
    }

    func readRecoveryInputs(maxBytes: UInt64) throws -> LiveRecoveryInputTree {
      recoveryInputs
    }

    func readIPSWInputs(maxBytes: UInt64) throws -> LiveIPSWInputTree {
      ipswInputs
    }

    func readInstalledSystemWiFi(maxBytes: UInt64) throws -> LiveInstalledSystemWiFiTree? {
      installedSystemWiFi
    }
  }
#endif
