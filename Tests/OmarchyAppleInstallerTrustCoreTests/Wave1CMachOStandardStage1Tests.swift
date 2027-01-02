#if os(macOS)
  import Foundation
  import RecoveryAccountCore
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  final class Wave1CMachOStandardStage1Tests: XCTestCase {
    private let espUUIDLower = "44444444-4444-4444-8444-444444444444"

    func testRecoveryBootModeStandardProperties() {
      XCTAssertEqual(RecoveryBootMode.standard.rawValue, "macho-standard")
      XCTAssertTrue(RecoveryBootMode.standard.isMachO)
      XCTAssertTrue(RecoveryBootMode.macho.isMachO)
      XCTAssertFalse(RecoveryBootMode.raw.isMachO)
      XCTAssertEqual(RecoveryBootMode.standard.stage1PayloadRelativePath, "macho/aura-boot.macho")
      XCTAssertEqual(RecoveryBootMode.standard.stage2ESPPath, "m1n1/boot.bin")
    }

    func testM1ToM3SelectStandardMachOWhenPresentAndNativeRecoveryGUIEnabled() throws {
      let members = [
        "esp/EFI/BOOT/BOOTAA64.EFI",
        "esp/aurora/stage1.bin",
        "esp/aurora/stage1-j613.bin",
        "esp/aurora/stage1.macho",
        "esp/m1n1/boot.bin",
        "esp/m1n1/boot-ctxr.bin",
        "esp/m1n1/boot-ctxr-j713.bin",
      ]

      let cases: [(String, UInt64, String)] = [
        ("j274ap", 0x8103, "26.6.2"),  // M1
        ("j413ap", 0x8112, "26.6.2"),  // M2
        ("j613ap", 0x8122, "26.6.2"),  // M3 (overrides board raw when stage1.macho present)
        ("j514sap", 0x6030, "27.2"),  // M3 Pro
      ]
      for (deviceClass, chipID, osFirmware) in cases {
        let strategy = try Stage1BootObjectBuilder.resolveStrategy(
          deviceClass: deviceClass,
          chipID: chipID,
          osFirmware: osFirmware,
          espMembers: members,
          commonStage1Policy: CommonStage1Policy(qualifiedMachines: [deviceClass: [osFirmware]]),
          nativeRecoveryGUI: true
        )
        XCTAssertEqual(
          strategy,
          .standardMachO(
            StandardMachOStage1Selection(
              stage1Member: "esp/aurora/stage1.macho",
              stage2Member: "esp/m1n1/boot.bin"
            )
          ),
          "expected standardMachO for \(deviceClass)"
        )
        XCTAssertEqual(strategy.bootMode, .standard)

        // ESP layout keeps m1n1/boot.bin and strips stage1.macho, stage1*.bin, and boot-ctxr*.bin.
        let layout = try ESPBoardLayout.plan(
          deviceClass: deviceClass,
          osFirmware: osFirmware,
          members: members,
          strategy: strategy
        )
        XCTAssertEqual(layout["esp/m1n1/boot.bin"], "m1n1/boot.bin")
        XCTAssertNil(layout["esp/aurora/stage1.macho"])
        XCTAssertNil(layout["esp/aurora/stage1.bin"])
        XCTAssertNil(layout["esp/aurora/stage1-j613.bin"])
        XCTAssertNil(layout["esp/m1n1/boot-ctxr.bin"])
        XCTAssertNil(layout["esp/m1n1/boot-ctxr-j713.bin"])
      }

      // Falls back to raw when nativeRecoveryGUI == false.
      let noGUI = try Stage1BootObjectBuilder.resolveStrategy(
        deviceClass: "j613ap",
        chipID: 0x8122,
        osFirmware: "26.6.2",
        espMembers: members,
        nativeRecoveryGUI: false
      )
      XCTAssertEqual(noGUI.bootMode, .raw)

      // Falls back to raw when esp/aurora/stage1.macho is absent.
      let noMachO = try Stage1BootObjectBuilder.resolveStrategy(
        deviceClass: "j613ap",
        chipID: 0x8122,
        osFirmware: "26.6.2",
        espMembers: members.filter { $0 != "esp/aurora/stage1.macho" },
        nativeRecoveryGUI: true
      )
      XCTAssertEqual(noMachO.bootMode, .raw)

      // Execute-window chips (M4, M5, Neo) remain on confinedMachO.
      let windowChips: [(String, UInt64)] = [
        ("j713ap", 0x8132),
        ("j700ap", 0x8140),
        ("j775cap", 0x6050),
      ]
      for (deviceClass, chipID) in windowChips {
        let strategy = try Stage1BootObjectBuilder.resolveStrategy(
          deviceClass: deviceClass,
          chipID: chipID,
          osFirmware: "27.2",
          espMembers: members,
          nativeRecoveryGUI: true
        )
        XCTAssertEqual(strategy.bootMode, .macho, "expected confinedMachO for \(deviceClass)")
      }
    }

    func testM3On272RequiresStandardMachOAndNeverFallsBackToRaw() throws {
      let members = [
        "esp/EFI/BOOT/BOOTAA64.EFI",
        "esp/aurora/stage1.bin",
        "esp/aurora/stage1-j613.bin",
        "esp/aurora/stage1.macho",
        "esp/m1n1/boot.bin",
      ]
      let m3Models: [(String, UInt64)] = [
        ("j613ap", 0x8122),
        ("j615ap", 0x8122),
        ("j504ap", 0x8122),
        ("j514sap", 0x6030),
        ("j516sap", 0x6030),
        ("j514cap", 0x6031),
        ("j516cap", 0x6031),
        ("j514map", 0x6034),
        ("j516map", 0x6034),
      ]
      for (deviceClass, chipID) in m3Models {
        let strategy = try Stage1BootObjectBuilder.resolveStrategy(
          deviceClass: deviceClass,
          chipID: chipID,
          osFirmware: "27.2",
          espMembers: members,
          commonStage1Policy: CommonStage1Policy(qualifiedMachines: [deviceClass: ["27.2"]]),
          nativeRecoveryGUI: true,
          allowStandardMachO: true
        )
        XCTAssertEqual(
          strategy.bootMode, .standard, "\(deviceClass) on 27.2 must use macho-standard")

        // Missing stage1.macho must fail closed and name the missing member.
        XCTAssertThrowsError(
          try Stage1BootObjectBuilder.resolveStrategy(
            deviceClass: deviceClass,
            chipID: chipID,
            osFirmware: "27.2",
            espMembers: members.filter { $0 != "esp/aurora/stage1.macho" },
            commonStage1Policy: CommonStage1Policy(qualifiedMachines: [deviceClass: ["27.2"]]),
            nativeRecoveryGUI: true,
            allowStandardMachO: true
          ),
          "missing stage1.macho on \(deviceClass) 27.2 must refuse raw fallback"
        ) { error in
          XCTAssertTrue(
            String(describing: error).contains("esp/aurora/stage1.macho"),
            "Unexpected error: \(error)")
        }

        // Missing m1n1/boot.bin must fail closed and name the missing member.
        XCTAssertThrowsError(
          try Stage1BootObjectBuilder.resolveStrategy(
            deviceClass: deviceClass,
            chipID: chipID,
            osFirmware: "27.2",
            espMembers: members.filter { $0 != "esp/m1n1/boot.bin" },
            commonStage1Policy: CommonStage1Policy(qualifiedMachines: [deviceClass: ["27.2"]]),
            nativeRecoveryGUI: true,
            allowStandardMachO: true
          ),
          "missing m1n1/boot.bin on \(deviceClass) 27.2 must refuse raw fallback"
        ) { error in
          XCTAssertTrue(
            String(describing: error).contains("esp/m1n1/boot.bin"),
            "Unexpected error: \(error)")
        }

        // Older Recovery bundle without macho-standard must fail closed and name it.
        XCTAssertThrowsError(
          try Stage1BootObjectBuilder.resolveStrategy(
            deviceClass: deviceClass,
            chipID: chipID,
            osFirmware: "27.2",
            espMembers: members,
            commonStage1Policy: CommonStage1Policy(qualifiedMachines: [deviceClass: ["27.2"]]),
            nativeRecoveryGUI: true,
            allowStandardMachO: false
          ),
          "allowStandardMachO=false on \(deviceClass) 27.2 must refuse raw fallback"
        ) { error in
          XCTAssertTrue(
            String(describing: error).contains("macho-standard"),
            "Unexpected error: \(error)")
        }

        // Non-native Recovery GUI must fail closed and name it.
        XCTAssertThrowsError(
          try Stage1BootObjectBuilder.resolveStrategy(
            deviceClass: deviceClass,
            chipID: chipID,
            osFirmware: "27.2",
            espMembers: members,
            commonStage1Policy: CommonStage1Policy(qualifiedMachines: [deviceClass: ["27.2"]]),
            nativeRecoveryGUI: false,
            allowStandardMachO: true
          ),
          "nativeRecoveryGUI=false on \(deviceClass) 27.2 must refuse raw fallback"
        ) { error in
          XCTAssertTrue(
            String(describing: error).contains("native Recovery GUI"),
            "Unexpected error: \(error)")
        }
      }
    }

    func testM3Firmware272KernelDenylistAndUKIUnameStreaming() throws {
      for deviceClass in [
        "j613ap", "j615ap", "j504ap", "j514sap", "j516sap", "j514cap", "j516cap",
        "j514map", "j516map",
      ] {
        XCTAssertTrue(
          M3Firmware272PayloadRequirements.requiresCheck(
            deviceClass: deviceClass, osFirmware: "27.2"))
        XCTAssertFalse(
          M3Firmware272PayloadRequirements.requiresCheck(
            deviceClass: deviceClass, osFirmware: "14.8.3"))
      }
      // The M3 iMac stays on older firmware, and the M5 Air isn't an M3.
      for deviceClass in ["j433ap", "j815ap"] {
        XCTAssertFalse(
          M3Firmware272PayloadRequirements.requiresCheck(
            deviceClass: deviceClass, osFirmware: "27.2"), deviceClass)
      }

      // The 14-core M3 Max needs release 26, the other M3 boards 24.
      for board in ["j514map", "J516MAP"] {
        XCTAssertEqual(
          M3Firmware272PayloadRequirements.minimumKernelRelease(deviceClass: board), 26)
      }
      XCTAssertEqual(
        M3Firmware272PayloadRequirements.minimumKernelRelease(deviceClass: "j514cap"), 24)
      for release in ["7.3.0-25-1-ARCH", "7.3.0-aurora25-1-ARCH"] {
        XCTAssertTrue(
          M3Firmware272PayloadRequirements.isKnownTooOldKernelRelease(release, minimumRelease: 26))
      }
      XCTAssertFalse(
        M3Firmware272PayloadRequirements.isKnownTooOldKernelRelease(
          "7.3.0-26-1-ARCH", minimumRelease: 26))

      // Known-too-old kernel releases (< 7.3.0 or 7.3.0 with release < 24) are refused.
      for tooOld in [
        "7.3.0-23-1-ARCH",
        "7.3.0-23-0.1-ARCH",
        "7.3.0-23-aurora",
        "7.3.0-aurora23-1-ARCH",
        "7.3.0-aurora23",
        "7.3.0-0-1-ARCH",
        "7.2.9-99-1-ARCH",
        "6.19.0-5-ARCH",
      ] {
        XCTAssertTrue(
          M3Firmware272PayloadRequirements.isKnownTooOldKernelRelease(tooOld),
          "Expected \(tooOld) to be refused"
        )
      }

      // Release 24+, newer kernels, RC builds, test packages, and unknown forms pass.
      for allowed in [
        "7.3.0-24-1-ARCH",
        "7.3.0-24-0.1-ARCH",
        "7.3.0-24-aurora",
        "7.3.0-25-1-ARCH",
        "7.3.0-aurora24-1-ARCH",
        "7.3.0-aurora25-1-ARCH",
        "7.4.0-rc1-1-ARCH",
        "7.4.0-ARCH",
        "7.4.0",
        "8.0.0-1-ARCH",
        "7.3.0-custom",
        "7.3.0",
        "unknown-kernel-name",
        "",
      ] {
        XCTAssertFalse(
          M3Firmware272PayloadRequirements.isKnownTooOldKernelRelease(allowed),
          "Expected \(allowed) to be allowed"
        )
      }

      // Direct PayloadZIPArchive.readUKIUname tests:
      // 1) Small UKI, 2) .uname straddling the 8 KiB PE header buffer boundary,
      // 3) Multi-chunk >1 MiB offset streaming.
      func makePEUKI(uname: String, unameOffset: Int) -> Data {
        let peOffset = 0x80
        let optionalSize = 112
        let sectionTableOffset = peOffset + 24 + optionalSize
        let unameBytes = Data(uname.utf8) + Data([0])
        var data = Data(repeating: 0, count: unameOffset + unameBytes.count)
        data[0] = 0x4D
        data[1] = 0x5A
        var lePEOffset = UInt32(peOffset).littleEndian
        withUnsafeBytes(of: &lePEOffset) { data.replaceSubrange(60..<64, with: $0) }
        data.replaceSubrange(peOffset..<(peOffset + 4), with: Data([0x50, 0x45, 0x00, 0x00]))
        var machine = UInt16(0xAA64).littleEndian
        var sectionCount = UInt16(1).littleEndian
        var optSize = UInt16(optionalSize).littleEndian
        var optMagic = UInt16(0x020B).littleEndian
        withUnsafeBytes(of: &machine) {
          data.replaceSubrange((peOffset + 4)..<(peOffset + 6), with: $0)
        }
        withUnsafeBytes(of: &sectionCount) {
          data.replaceSubrange((peOffset + 6)..<(peOffset + 8), with: $0)
        }
        withUnsafeBytes(of: &optSize) {
          data.replaceSubrange((peOffset + 20)..<(peOffset + 22), with: $0)
        }
        withUnsafeBytes(of: &optMagic) {
          data.replaceSubrange((peOffset + 24)..<(peOffset + 26), with: $0)
        }
        data.replaceSubrange(
          sectionTableOffset..<(sectionTableOffset + 8), with: Data(".uname\0\0".utf8))
        var virtualSize = UInt32(unameBytes.count).littleEndian
        var rawSize = UInt32(unameBytes.count).littleEndian
        var rawOffset = UInt32(unameOffset).littleEndian
        withUnsafeBytes(of: &virtualSize) {
          data.replaceSubrange((sectionTableOffset + 8)..<(sectionTableOffset + 12), with: $0)
        }
        withUnsafeBytes(of: &rawSize) {
          data.replaceSubrange((sectionTableOffset + 16)..<(sectionTableOffset + 20), with: $0)
        }
        withUnsafeBytes(of: &rawOffset) {
          data.replaceSubrange((sectionTableOffset + 20)..<(sectionTableOffset + 24), with: $0)
        }
        data.replaceSubrange(unameOffset..<(unameOffset + unameBytes.count), with: unameBytes)
        return data
      }

      let tmpDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("uki-stream-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
      defer { try? FileManager.default.removeItem(at: tmpDir) }

      for (uname, offset) in [
        ("7.3.0-23-1-ARCH", 0x200),
        ("7.3.0-24-0.1-ARCH", 8_188),
        ("7.4.0-rc1-1-ARCH", 1_200_000),
      ] {
        let zipData = try PayloadZIPArchiveTests.buildZIP([
          .init(
            path: PayloadZIPArchive.auroraUKIMember,
            data: makePEUKI(uname: uname, unameOffset: offset),
            method: 8
          )
        ])
        let zipURL = tmpDir.appendingPathComponent("uki-\(offset).zip")
        try zipData.write(to: zipURL)
        let fh = try FileHandle(forReadingFrom: zipURL)
        defer { try? fh.close() }
        let archive = try PayloadZIPArchive(
          fileHandle: fh,
          fileName: zipURL.lastPathComponent,
          totalSizeBytes: UInt64(zipData.count),
          containerSHA256: SHA256Digest(hashing: zipData)
        )
        XCTAssertEqual(try archive.readUKIUname(), uname, "offset=\(offset)")
      }

      // A UKI with an unknown layout passes validate() without blocking signed images.
      // It is longer than one 1 MiB chunk, so the read has to go on after the layout is refused.
      let unknownLayout = Data("NOT_A_PE_BINARY".utf8) + Data(repeating: 0, count: 1_200_000)
      let corruptZIP = try PayloadZIPArchiveTests.buildZIP([
        .init(
          path: PayloadZIPArchive.auroraUKIMember,
          data: unknownLayout,
          method: 0
        )
      ])
      let corruptURL = tmpDir.appendingPathComponent("corrupt.zip")
      try corruptZIP.write(to: corruptURL)
      let corruptFH = try FileHandle(forReadingFrom: corruptURL)
      defer { try? corruptFH.close() }
      let corruptArchive = try PayloadZIPArchive(
        fileHandle: corruptFH,
        fileName: corruptURL.lastPathComponent,
        totalSizeBytes: UInt64(corruptZIP.count),
        containerSHA256: SHA256Digest(hashing: corruptZIP)
      )
      XCTAssertNoThrow(
        try M3Firmware272PayloadRequirements.validate(
          deviceClass: "j613ap", osFirmware: "27.2", payloadZIP: corruptArchive)
      )
      XCTAssertNil(try corruptArchive.readUKIUname())

      // A UKI whose bytes don't match their CRC throws, whether or not its layout is known.
      for (name, data) in [
        ("known", makePEUKI(uname: "7.3.0-24-1-ARCH", unameOffset: 0x200)),
        ("unknown", unknownLayout),
      ] {
        let zipData = try PayloadZIPArchiveTests.buildZIP([
          .init(
            path: PayloadZIPArchive.auroraUKIMember, data: data, method: 0, overrideCRC32: 1)
        ])
        let zipURL = tmpDir.appendingPathComponent("bad-crc-\(name).zip")
        try zipData.write(to: zipURL)
        let fh = try FileHandle(forReadingFrom: zipURL)
        defer { try? fh.close() }
        let archive = try PayloadZIPArchive(
          fileHandle: fh,
          fileName: zipURL.lastPathComponent,
          totalSizeBytes: UInt64(zipData.count),
          containerSHA256: SHA256Digest(hashing: zipData)
        )
        XCTAssertThrowsError(
          try M3Firmware272PayloadRequirements.validate(
            deviceClass: "j613ap", osFirmware: "27.2", payloadZIP: archive), name)
      }
    }

    func testStandardMachOValidationAndFillTargetsStandardStage2Path() throws {
      let macho = makeMinimalMachOStage1()
      try Stage1BootObjectBuilder.validateMachOStage1(
        image: macho,
        stage2Path: AuraStage1Format.standardStage2Path
      )
      let filled = try Stage1BootObjectBuilder.fillMachOStage1(
        image: macho,
        espUUID: espUUIDLower,
        stage2Path: AuraStage1Format.standardStage2Path
      )
      try MachOBootObject.check(filled)
      let config = try Stage1Configuration.read(filled)
      XCTAssertEqual(config.espUUID, espUUIDLower)
      XCTAssertEqual(config.stage2Path, "m1n1/boot.bin")
    }

    func testBootModeCompatibilityMatrix() {
      // M1–M3 (non-execute-window): raw and standard allowed; confined macho rejected.
      for chip: UInt64 in [0x8103, 0x6000, 0x8112, 0x8122, 0x6030] {
        XCTAssertTrue(
          RecoveryBootMode.raw.isCompatible(withChipID: chip, deviceIdentifier: "apple,j274"))
        XCTAssertTrue(
          RecoveryBootMode.standard.isCompatible(withChipID: chip, deviceIdentifier: "apple,j274"))
        XCTAssertFalse(
          RecoveryBootMode.macho.isCompatible(withChipID: chip, deviceIdentifier: "apple,j274"))
      }
      // Neo (A18 Pro, apple,j700): raw and confined macho allowed; standard rejected.
      XCTAssertTrue(
        RecoveryBootMode.raw.isCompatible(withChipID: 0x8140, deviceIdentifier: "apple,j700"))
      XCTAssertTrue(
        RecoveryBootMode.macho.isCompatible(withChipID: 0x8140, deviceIdentifier: "apple,j700"))
      XCTAssertFalse(
        RecoveryBootMode.standard.isCompatible(withChipID: 0x8140, deviceIdentifier: "apple,j700"))
      // Other execute-window chips (M4, M5+): confined macho only.
      for (chip, device) in [(UInt64(0x8132), "apple,j713"), (0x6050, "apple,j775c")] {
        XCTAssertFalse(
          RecoveryBootMode.raw.isCompatible(withChipID: chip, deviceIdentifier: device))
        XCTAssertFalse(
          RecoveryBootMode.standard.isCompatible(withChipID: chip, deviceIdentifier: device))
        XCTAssertTrue(
          RecoveryBootMode.macho.isCompatible(withChipID: chip, deviceIdentifier: device))
      }
    }

    func testRemovalRecognitionAcceptsMachOStandardAndRejectsConfinedPath() throws {
      let infoPlist = try PropertyListSerialization.data(
        fromPropertyList: ["CFBundleIdentifier": RecoveryTemplateIdentity.identifier],
        format: .xml,
        options: 0
      )
      func makeConfig(mode: String, stage2Path: String) throws -> Data {
        try JSONSerialization.data(
          withJSONObject: [
            "schema": 2,
            "volumeName": "Omarchy",
            "systemUUID": "11111111-1111-4111-8111-111111111111",
            "groupUUID": "22222222-2222-4222-8222-222222222222",
            "prebootUUID": "33333333-3333-4333-8333-333333333333",
            "espUUID": "44444444-4444-4444-8444-444444444444",
            "bootMode": mode,
            "stage2Path": stage2Path,
            "bootstrap": NSNull(),
          ]
        )
      }
      XCTAssertNotNil(
        RemovalEvidence.recoveryBinding(
          installConfig: try makeConfig(mode: "macho-standard", stage2Path: "m1n1/boot.bin"),
          infoPlist: infoPlist
        )
      )
      XCTAssertNil(
        RemovalEvidence.recoveryBinding(
          installConfig: try makeConfig(mode: "macho-standard", stage2Path: "m1n1/boot-ctxr.bin"),
          infoPlist: infoPlist
        )
      )
    }

    func testLegacyRawFallbackStrategyOnDualFormatPayload() throws {
      let members = [
        "esp/EFI/BOOT/BOOTAA64.EFI",
        "esp/aurora/stage1.bin",
        "esp/aurora/stage1.macho",
        "esp/m1n1/boot.bin",
        "esp/m1n1/boot-ctxr.bin",
      ]
      let policy = CommonStage1Policy(qualifiedMachines: ["j314sap": ["26.6.2"]])
      let current = try Stage1BootObjectBuilder.resolveStrategy(
        deviceClass: "j314sap",
        chipID: 0x6000,
        osFirmware: "26.6.2",
        espMembers: members,
        commonStage1Policy: policy,
        nativeRecoveryGUI: true
      )
      XCTAssertEqual(current.bootMode, .standard)
      let fallback = try Stage1BootObjectBuilder.resolveStrategy(
        deviceClass: "j314sap",
        chipID: 0x6000,
        osFirmware: "26.6.2",
        espMembers: members,
        commonStage1Policy: policy,
        nativeRecoveryGUI: true,
        allowStandardMachO: false
      )
      XCTAssertEqual(fallback, .commonAuroraRaw(Stage1BootObjectBuilder.commonStage1))
      XCTAssertEqual(Stage1BootObjectBuilder.maxStandardStage2Bytes, 256 << 20)

      // Exercise verifyRecordedESPCheckpoint end-to-end on a dual-format payload:
      // a pre-Wave-1C common-raw checkpoint retained esp/aurora/stage1.bin on the ESP.
      let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(
        "wave1c-resume-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(
        at: tempDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      defer { try? FileManager.default.removeItem(at: tempDir) }

      let zipBytes = try PayloadZIPArchiveTests.buildZIP([
        PayloadZIPArchiveTests.SyntheticZIPEntry(
          path: "esp/EFI/BOOT/BOOTAA64.EFI", data: Data("EFI".utf8)),
        PayloadZIPArchiveTests.SyntheticZIPEntry(
          path: "esp/aurora/stage1.bin", data: Data("STAGE1-RAW".utf8)),
        PayloadZIPArchiveTests.SyntheticZIPEntry(
          path: "esp/aurora/stage1.macho", data: Data("STAGE1-MACHO".utf8)),
        PayloadZIPArchiveTests.SyntheticZIPEntry(
          path: "esp/m1n1/boot.bin", data: Data("BOOT-STD".utf8)),
        PayloadZIPArchiveTests.SyntheticZIPEntry(
          path: "esp/m1n1/boot-ctxr.bin", data: Data("BOOT-CTXR".utf8)),
      ])
      let (archive, _) = try PayloadZIPArchiveTests.openArchive(from: zipBytes, in: tempDir)
      let espDir = tempDir.appendingPathComponent("esp", isDirectory: true)
      try archive.extractESPTree(to: espDir, fileMode: 0o644, directoryMode: 0o755)
      let legacyLayout = try ESPBoardLayout.plan(
        deviceClass: "j314sap",
        osFirmware: "26.6.2",
        members: archive.nonDirectoryESPMembers,
        strategy: fallback
      )
      try ESPBoardLayout.apply(
        layout: legacyLayout,
        allPayloadMembers: archive.nonDirectoryESPMembers,
        to: espDir
      )
      let recorded = try ESPTreeVerifier.verifyESPTree(
        espMountURL: espDir,
        payloadZIP: archive,
        layout: legacyLayout
      )

      // Without fallbackStrategy, current standardMachO strategy rejects the retained stage1.bin.
      XCTAssertThrowsError(
        try ESPTreeVerifier.verifyRecordedESPCheckpoint(
          espMountURL: espDir,
          payloadZIP: archive,
          deviceClass: "j314sap",
          osFirmware: "26.6.2",
          strategy: current,
          expectedBytes: recorded.installedBytes,
          expectedSHA256: recorded.sha256Hex
        )
      )
      // With fallbackStrategy, exact (bytes, sha256) match succeeds.
      XCTAssertNoThrow(
        try ESPTreeVerifier.verifyRecordedESPCheckpoint(
          espMountURL: espDir,
          payloadZIP: archive,
          deviceClass: "j314sap",
          osFirmware: "26.6.2",
          strategy: current,
          fallbackStrategy: fallback,
          expectedBytes: recorded.installedBytes,
          expectedSHA256: recorded.sha256Hex
        )
      )
      // Tampered digest still fails closed even with fallbackStrategy.
      XCTAssertThrowsError(
        try ESPTreeVerifier.verifyRecordedESPCheckpoint(
          espMountURL: espDir,
          payloadZIP: archive,
          deviceClass: "j314sap",
          osFirmware: "26.6.2",
          strategy: current,
          fallbackStrategy: fallback,
          expectedBytes: recorded.installedBytes,
          expectedSHA256: String(repeating: "0", count: 64)
        )
      )

      // J613 (M3 Air, 0x8122) on 26.6.2 with stage1.macho + boot.bin and NO raw Stage 1 member:
      // allowStandardMachO: false throws missingRequiredESPMember, so optional fallback is nil
      // while the valid current standard checkpoint still resumes and tampered digests still fail.
      let j613ZipBytes = try PayloadZIPArchiveTests.buildZIP([
        PayloadZIPArchiveTests.SyntheticZIPEntry(
          path: "esp/EFI/BOOT/BOOTAA64.EFI", data: Data("EFI".utf8)),
        PayloadZIPArchiveTests.SyntheticZIPEntry(
          path: "esp/aurora/stage1.macho", data: Data("STAGE1-MACHO".utf8)),
        PayloadZIPArchiveTests.SyntheticZIPEntry(
          path: "esp/m1n1/boot.bin", data: Data("BOOT-STD".utf8)),
      ])
      let j613Dir = tempDir.appendingPathComponent("j613", isDirectory: true)
      try FileManager.default.createDirectory(
        at: j613Dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      let (j613Archive, _) = try PayloadZIPArchiveTests.openArchive(from: j613ZipBytes, in: j613Dir)
      let j613Strategy = try Stage1BootObjectBuilder.resolveStrategy(
        deviceClass: "j613ap",
        chipID: 0x8122,
        osFirmware: "26.6.2",
        espMembers: j613Archive.nonDirectoryESPMembers,
        nativeRecoveryGUI: true
      )
      XCTAssertEqual(j613Strategy.bootMode, .standard)
      let j613Fallback = try? Stage1BootObjectBuilder.resolveStrategy(
        deviceClass: "j613ap",
        chipID: 0x8122,
        osFirmware: "26.6.2",
        espMembers: j613Archive.nonDirectoryESPMembers,
        nativeRecoveryGUI: true,
        allowStandardMachO: false
      )
      XCTAssertNil(j613Fallback)
      let j613ESP = j613Dir.appendingPathComponent("esp", isDirectory: true)
      try j613Archive.extractESPTree(to: j613ESP, fileMode: 0o644, directoryMode: 0o755)
      let j613Layout = try ESPBoardLayout.plan(
        deviceClass: "j613ap",
        osFirmware: "26.6.2",
        members: j613Archive.nonDirectoryESPMembers,
        strategy: j613Strategy
      )
      try ESPBoardLayout.apply(
        layout: j613Layout,
        allPayloadMembers: j613Archive.nonDirectoryESPMembers,
        to: j613ESP
      )
      let j613Recorded = try ESPTreeVerifier.verifyESPTree(
        espMountURL: j613ESP,
        payloadZIP: j613Archive,
        layout: j613Layout
      )
      XCTAssertNoThrow(
        try ESPTreeVerifier.verifyRecordedESPCheckpoint(
          espMountURL: j613ESP,
          payloadZIP: j613Archive,
          deviceClass: "j613ap",
          osFirmware: "26.6.2",
          strategy: j613Strategy,
          fallbackStrategy: j613Fallback,
          expectedBytes: j613Recorded.installedBytes,
          expectedSHA256: j613Recorded.sha256Hex
        )
      )
      XCTAssertThrowsError(
        try ESPTreeVerifier.verifyRecordedESPCheckpoint(
          espMountURL: j613ESP,
          payloadZIP: j613Archive,
          deviceClass: "j613ap",
          osFirmware: "26.6.2",
          strategy: j613Strategy,
          fallbackStrategy: j613Fallback,
          expectedBytes: j613Recorded.installedBytes,
          expectedSHA256: String(repeating: "f", count: 64)
        )
      )
    }

    func testValidateFullOSPackageStandardStage2Boundaries() throws {
      let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(
        "wave1c-stage2-bounds-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(
        at: tempDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      defer { try? FileManager.default.removeItem(at: tempDir) }

      let metadata = try NativeFullOSPackageMetadata.parse(
        from: try JSONSerialization.data(
          withJSONObject: [
            "os_list": [
              [
                "omarchy_target": "apple-silicon-full-os",
                "default_os_name": "Omarchy",
                "boot_object": "m1n1.bin",
                "next_object": "m1n1/boot.bin",
                "icon": "omarchy-volume.icns",
                "package": "payload.zip",
                "supported_fw": ["26.6.2"],
                "partitions": [
                  [
                    "name": "EFI", "type": "EFI", "size": "500MB", "format": "fat",
                    "source": "esp", "copy_firmware": true, "copy_installer_data": true,
                  ],
                  ["name": "Boot", "type": "Linux", "size": "1GB", "image": "boot.img"],
                  [
                    "name": "Root", "type": "Linux", "size": "10GB", "image": "root.img",
                    "expand": true,
                  ],
                ],
              ]
            ]
          ]
        )
      )
      let standardStrategy = Stage1BootStrategy.standardMachO(
        StandardMachOStage1Selection(
          stage1Member: "esp/aurora/stage1.macho",
          stage2Member: "esp/m1n1/boot.bin"
        )
      )

      func openPackage(bootBinEntry: PayloadZIPArchiveTests.SyntheticZIPEntry) throws
        -> PayloadZIPArchive
      {
        let zipBytes = try PayloadZIPArchiveTests.buildZIP([
          PayloadZIPArchiveTests.SyntheticZIPEntry(
            path: "boot.img", data: Data(repeating: 0x11, count: 4096)),
          PayloadZIPArchiveTests.SyntheticZIPEntry(
            path: "root.img", data: Data(repeating: 0x22, count: 4096)),
          PayloadZIPArchiveTests.SyntheticZIPEntry(
            path: "omarchy-volume.icns", data: Data("ICON".utf8)),
          PayloadZIPArchiveTests.SyntheticZIPEntry(
            path: "esp/EFI/BOOT/BOOTAA64.EFI", data: Data("EFI".utf8)),
          PayloadZIPArchiveTests.SyntheticZIPEntry(
            path: "esp/aurora/stage1.macho", data: Data("STAGE1-MACHO".utf8)),
          bootBinEntry,
        ])
        let runDir = tempDir.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(
          at: runDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        return try PayloadZIPArchiveTests.openArchive(from: zipBytes, in: runDir).0
      }

      let maxBytes = UInt64(Stage1BootObjectBuilder.maxStandardStage2Bytes)
      XCTAssertEqual(maxBytes, 256 << 20)

      // Empty standard Stage 2 is rejected.
      let emptyArchive = try openPackage(
        bootBinEntry: .init(path: "esp/m1n1/boot.bin", data: Data())
      )
      for strategy in [Stage1BootStrategy?.some(standardStrategy), nil] {
        XCTAssertThrowsError(
          try emptyArchive.validateFullOSPackage(metadata: metadata, strategy: strategy)
        ) { error in
          guard case PayloadZIPArchiveError.invalidImageSize(member: "esp/m1n1/boot.bin", _) = error
          else {
            return XCTFail("expected invalidImageSize for empty boot.bin, got \(error)")
          }
        }
      }

      // Exactly 256 MiB standard Stage 2 is accepted.
      let exactArchive = try openPackage(
        bootBinEntry: .init(
          path: "esp/m1n1/boot.bin",
          data: Data("STAGE2".utf8),
          method: 8,
          forceZIP64: true,
          overrideUncompressedSize: maxBytes
        )
      )
      XCTAssertNoThrow(
        try exactArchive.validateFullOSPackage(metadata: metadata, strategy: standardStrategy)
      )
      XCTAssertNoThrow(
        try exactArchive.validateFullOSPackage(metadata: metadata, strategy: nil)
      )

      // 256 MiB + 1 byte standard Stage 2 is rejected.
      let oversizedArchive = try openPackage(
        bootBinEntry: .init(
          path: "esp/m1n1/boot.bin",
          data: Data("STAGE2".utf8),
          method: 8,
          forceZIP64: true,
          overrideUncompressedSize: maxBytes + 1
        )
      )
      for strategy in [Stage1BootStrategy?.some(standardStrategy), nil] {
        XCTAssertThrowsError(
          try oversizedArchive.validateFullOSPackage(metadata: metadata, strategy: strategy)
        ) { error in
          guard case PayloadZIPArchiveError.invalidImageSize(member: "esp/m1n1/boot.bin", _) = error
          else {
            return XCTFail("expected invalidImageSize for oversized boot.bin, got \(error)")
          }
        }
      }
    }

    func testRecoveryBundleInventorySupportedBootModesParsing() throws {
      func makePlistData(extra: [String: Any]) throws -> Data {
        var dict: [String: Any] = [
          "CFBundleExecutable": "OmarchyRecovery",
          "CFBundleIdentifier": RecoveryTemplateIdentity.identifier,
          "CFBundleDisplayName": InstallerProductIdentity.appName,
          "OmarchyRecoveryBuildMode": "recovery",
          "OmarchyRecoveryDataLayout": "external-install-data-v1",
        ]
        for (k, v) in extra { dict[k] = v }
        return try PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)
      }

      // Omitting OmarchyRecoveryBootModes defaults to [.raw, .macho] (no .standard).
      XCTAssertEqual(
        try RecoveryBundleInventory.supportedBootModes(
          fromInfoPlistData: try makePlistData(extra: [:])),
        [.raw, .macho]
      )
      // Declaring all three modes enables .standard (unknown future strings ignored).
      XCTAssertEqual(
        try RecoveryBundleInventory.supportedBootModes(
          fromInfoPlistData: try makePlistData(extra: [
            RecoveryBundleInventory.bootModesInfoPlistKey: [
              "raw", "macho-standard", "macho", "future-mode",
            ]
          ])),
        [.raw, .standard, .macho]
      )
      // Non-array or non-string elements fail closed.
      for badValue: Any in ["macho-standard", [1, 2], ["raw", 42]] {
        XCTAssertThrowsError(
          try RecoveryBundleInventory.supportedBootModes(
            fromInfoPlistData: try makePlistData(extra: [
              RecoveryBundleInventory.bootModesInfoPlistKey: badValue
            ]))
        ) { error in
          guard case RecoveryBundleInventoryError.invalidBundleMetadata = error else {
            return XCTFail("expected invalidBundleMetadata for \(badValue), got \(error)")
          }
        }
      }
    }

    private func makeMinimalMachOStage1() -> Data {
      func le<T: FixedWidthInteger>(_ value: T) -> [UInt8] {
        withUnsafeBytes(of: value.littleEndian, Array.init)
      }
      func name16(_ name: String) -> [UInt8] {
        Array(name.utf8) + [UInt8](repeating: 0, count: 16 - name.utf8.count)
      }
      let base: UInt64 = 0xFFFF_FE00_0700_4000
      let rawSize: UInt64 = 0x18000
      var raw = [UInt8](repeating: 0, count: Int(rawSize))
      let auraHeader =
        Array("AURALOAD".utf8) + le(UInt32(1)) + le(UInt32(1)) + le(rawSize) + le(UInt64(0))
      raw.replaceSubrange(0x808..<(0x808 + auraHeader.count), with: auraHeader)
      let magic = Array("AURORA-S1-CFG01\0".utf8)
      let body = le(UInt32(1)) + le(UInt32(0)) + [UInt8](repeating: 0, count: 40 + 192)
      let crc = crc32(body)
      let block = magic + body + le(crc)
      raw.replaceSubrange(0x9000..<(0x9000 + block.count), with: block)
      let tail = Array("STACKBOT".utf8)
      raw.replaceSubrange((raw.count - tail.count)..<raw.count, with: tail)

      func seg(_ name: String, _ offset: UInt64, _ size: UInt64) -> [UInt8] {
        le(UInt32(0x19)) + le(UInt32(72)) + name16(name)
          + le(base + offset) + le(size) + le(offset) + le(size)
          + le(UInt32(1)) + le(UInt32(1)) + le(UInt32(0)) + le(UInt32(0))
      }
      let info = 0x10000 + rawSize
      let linkedit = info + 0x4000
      var regs = [UInt64](repeating: 0, count: 34)
      regs[32] = base + 0x10800
      var thread = le(UInt32(5)) + le(UInt32(16 + 34 * 8)) + le(UInt32(6)) + le(UInt32(0x44))
      for r in regs { thread += le(r) }
      let cmds =
        seg("__TEXT", 0, 0x8000)
        + seg("__PRELINK_TEXT", 0x8000, 0x8000)
        + seg("__TEXT_EXEC", 0x10000, rawSize)
        + seg("__PRELINK_INFO", info, 0x4000)
        + seg("__LINKEDIT", linkedit, 0x4000)
        + thread
      let hdr =
        le(UInt32(0xFEED_FACF)) + le(UInt32(0x0100_000C)) + le(UInt32(0xC000_0002))
        + le(UInt32(12)) + le(UInt32(6)) + le(UInt32(cmds.count))
        + le(UInt32(0)) + le(UInt32(0))
      var data = [UInt8](repeating: 0, count: Int(linkedit + 0x4000))
      data.replaceSubrange(0..<(hdr.count + cmds.count), with: hdr + cmds)
      data.replaceSubrange(0x10000..<(0x10000 + raw.count), with: raw)
      return Data(data)
    }

    private func crc32(_ bytes: [UInt8]) -> UInt32 {
      var crc: UInt32 = 0xFFFF_FFFF
      for b in bytes {
        crc ^= UInt32(b)
        for _ in 0..<8 { crc = (crc >> 1) ^ ((crc & 1) == 0 ? 0 : 0xEDB8_8320) }
      }
      return ~crc
    }
  }
#endif
