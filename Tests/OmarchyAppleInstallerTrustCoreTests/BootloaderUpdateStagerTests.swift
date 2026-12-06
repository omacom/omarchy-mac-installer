#if os(macOS)
  import Compression
  import Foundation
  import RecoveryAccountCore
  import XCTest
  import zlib
  @testable import OmarchyAppleInstallerTrustCore

  final class BootloaderUpdateStagerTests: XCTestCase {
    private static let espUUID = "44444444-4444-4444-8444-444444444444"
    private static let systemUUID = "11111111-1111-4111-8111-111111111111"
    private static let groupUUID = "22222222-2222-4222-8222-222222222222"
    private static let prebootUUID = "33333333-3333-4333-8333-333333333333"

    private var repoRoot: URL {
      URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
    }

    private var checkedInBundleDir: URL {
      repoRoot.appendingPathComponent("Packaging/bootloader-update", isDirectory: true)
    }

    private func makeTempDir() throws -> URL {
      let url = FileManager.default.temporaryDirectory
        .appendingPathComponent("bootloader-update-\(UUID().uuidString)", isDirectory: true)
      try FileManager.default.createDirectory(
        at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      addTeardownBlock { try? FileManager.default.removeItem(at: url) }
      return url
    }

    private func u32LE(_ v: UInt32) -> Data { withUnsafeBytes(of: v.littleEndian) { Data($0) } }
    private func u64LE(_ v: UInt64) -> Data { withUnsafeBytes(of: v.littleEndian) { Data($0) } }
    private func u32BE(_ v: UInt32) -> Data { withUnsafeBytes(of: v.bigEndian) { Data($0) } }

    private func gzipCompress(_ payload: Data) -> Data {
      let src = [UInt8](payload)
      let cap = max(payload.count * 2 + 1024, 4096)
      let dst = UnsafeMutablePointer<UInt8>.allocate(capacity: cap)
      defer { dst.deallocate() }
      let count = src.withUnsafeBufferPointer {
        compression_encode_buffer(dst, cap, $0.baseAddress!, $0.count, nil, COMPRESSION_ZLIB)
      }
      let crc = src.withUnsafeBufferPointer {
        UInt32(truncatingIfNeeded: zlib.crc32(0, $0.baseAddress, uInt($0.count)))
      }
      var out = Data([0x1F, 0x8B, 0x08, 0, 0, 0, 0, 0, 0, 3])
      out.append(dst, count: count)
      out.append(u32LE(crc))
      out.append(u32LE(UInt32(truncatingIfNeeded: src.count)))
      return out
    }

    private func lzfseCompress(_ payload: Data) -> Data {
      let src = [UInt8](payload)
      let cap = max(payload.count * 2 + 4096, 8192)
      let dst = UnsafeMutablePointer<UInt8>.allocate(capacity: cap)
      defer { dst.deallocate() }
      let count = src.withUnsafeBufferPointer {
        compression_encode_buffer(dst, cap, $0.baseAddress!, $0.count, nil, COMPRESSION_LZFSE)
      }
      return Data(bytes: dst, count: count)
    }

    private func makeValidLiveStage2(
      auraVersion: String = "1.0.0b18-gbddf4541",
      hasCtxrUBoot: Bool = true
    ) -> Data {
      let imageSize = 0x4000
      var aura = Data(repeating: 0, count: imageSize)
      let hdr = MachOBootObject.loadHeaderOffset
      aura.replaceSubrange(hdr..<(hdr + 8), with: Data("AURALOAD".utf8))
      aura.replaceSubrange((hdr + 8)..<(hdr + 12), with: u32LE(1))
      aura.replaceSubrange((hdr + 12)..<(hdr + 16), with: u32LE(7))
      aura.replaceSubrange((hdr + 16)..<(hdr + 24), with: u64LE(UInt64(imageSize)))
      let banner = Data(("##aura_ver##" + auraVersion + "\0").utf8)
      aura.replaceSubrange(0x1000..<(0x1000 + banner.count), with: banner)
      var dtb = Data([0xD0, 0x0D, 0xFE, 0xED])
      dtb.append(u32BE(64))
      dtb.append(Data(repeating: 0xAA, count: 56))
      let uboot = Data(
        (hasCtxrUBoot ? "u-boot aurora,ctxr-exec-window ok\0" : "old u-boot\0").utf8)
      return aura + dtb + gzipCompress(uboot)
    }

    /// Creates a realistic completed raw-mode stub System volume layout with 0700 directories.
    private func makeInstalledRawStub(
      in root: URL,
      includeAllowCustomBootArgs: Bool = false,
      mode: String = "raw",
      deferredAccount: Bool = true
    ) throws -> URL {
      let fm = FileManager.default
      let system = root.appendingPathComponent("StubSystem", isDirectory: true)
      let stateDir = system.appendingPathComponent("Aurora/Recovery/State", isDirectory: true)
      let installData = system.appendingPathComponent(
        "Aurora/Recovery/InstallData", isDirectory: true)
      let payloads = installData.appendingPathComponent("AuraPayloads", isDirectory: true)
      let rawDir = payloads.appendingPathComponent("raw", isDirectory: true)
      let vendorDir = payloads.appendingPathComponent("vendorfw", isDirectory: true)
      let coreServices = system.appendingPathComponent(
        "System/Library/CoreServices", isDirectory: true)
      let recoveryApp = system.appendingPathComponent(
        InstallerProductIdentity.recoveryAppBundleName, isDirectory: true)
      for dir in [stateDir, rawDir, vendorDir, coreServices, recoveryApp] {
        try fm.createDirectory(
          at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      }
      // Ensure every ancestor directory has no group/world write bits.
      for rel in [
        "Aurora", "Aurora/Recovery", "Aurora/Recovery/State", "Aurora/Recovery/InstallData",
        "Aurora/Recovery/InstallData/AuraPayloads", "Aurora/Recovery/InstallData/AuraPayloads/raw",
        "Aurora/Recovery/InstallData/AuraPayloads/vendorfw",
        InstallerProductIdentity.recoveryAppBundleName,
      ] {
        try fm.setAttributes(
          [.posixPermissions: 0o700], ofItemAtPath: system.appendingPathComponent(rel).path)
      }
      try Data("old-recovery-app".utf8).write(to: recoveryApp.appendingPathComponent("marker"))

      let rawStage1 = Data("RAW-AURA-STAGE1-BYTES".utf8)
      let oldBootBin = Data("OLD-BOOT-BIN".utf8)
      let fwTar = Data("VENDOR-FW-TAR".utf8)
      let fwCpio = Data("VENDOR-FW-CPIO".utf8)
      let fwManifest = Data("VENDOR-FW-MANIFEST\n".utf8)
      try rawStage1.write(to: rawDir.appendingPathComponent("aura-raw.bin"))
      try oldBootBin.write(to: rawDir.appendingPathComponent("boot.bin"))
      try fwTar.write(to: vendorDir.appendingPathComponent("firmware.tar"))
      try fwCpio.write(to: vendorDir.appendingPathComponent("firmware.cpio"))
      try fwManifest.write(to: vendorDir.appendingPathComponent("manifest.txt"))

      func entry(_ data: Data) -> [String: Any] {
        ["sha256": BootloaderUpdateBundleLoader.sha256Hex(data), "bytes": data.count]
      }
      let manifest: [String: Any] = [
        "schema": 2,
        "modes": ["raw": ["espPath": "m1n1/boot.bin"]],
        "vendorFirmware": [
          "vendorfw/firmware.cpio", "vendorfw/firmware.tar", "vendorfw/manifest.txt",
        ],
        "files": [
          "raw/aura-raw.bin": entry(rawStage1),
          "raw/boot.bin": entry(oldBootBin),
          "vendorfw/firmware.tar": entry(fwTar),
          "vendorfw/firmware.cpio": entry(fwCpio),
          "vendorfw/manifest.txt": entry(fwManifest),
        ],
      ]
      try JSONSerialization.data(withJSONObject: manifest, options: [.prettyPrinted, .sortedKeys])
        .write(to: payloads.appendingPathComponent("manifest.json"))

      var config: [String: Any] = [
        "schema": 2,
        "systemUUID": Self.systemUUID,
        "groupUUID": Self.groupUUID,
        "prebootUUID": Self.prebootUUID,
        "espUUID": Self.espUUID,
        "bootMode": mode,
        "stage2Path": mode == "macho" ? "m1n1/boot-ctxr.bin" : "m1n1/boot.bin",
      ]
      if includeAllowCustomBootArgs {
        config["allowCustomBootArguments"] = true
      }
      try JSONSerialization.data(withJSONObject: config, options: [.prettyPrinted, .sortedKeys])
        .write(to: installData.appendingPathComponent("install-config.json"))

      let receipt: [String: Any] = [
        "status": "installed",
        "mode": mode,
        "stage2Path": mode == "macho" ? "m1n1/boot-ctxr.bin" : "m1n1/boot.bin",
        "stage1SHA256": BootloaderUpdateBundleLoader.sha256Hex(rawStage1),
        "stage2SHA256": BootloaderUpdateBundleLoader.sha256Hex(oldBootBin),
        "recoveryAccountDeferred": deferredAccount,
      ]
      try JSONSerialization.data(withJSONObject: receipt, options: [.prettyPrinted, .sortedKeys])
        .write(to: stateDir.appendingPathComponent("installation.json"))

      let launchPlist = try PropertyListSerialization.data(
        fromPropertyList: ["AppName": InstallerProductIdentity.recoveryAppBundleName],
        format: .xml, options: 0)
      try launchPlist.write(to: system.appendingPathComponent("IAPhysicalMedia-disabled.plist"))

      let versionPlist = try PropertyListSerialization.data(
        fromPropertyList: [
          "ProductName": "macOS", "ProductVersion": "26.4", "ProductBuildVersion": "25E246",
        ],
        format: .xml, options: 0)
      try versionPlist.write(to: coreServices.appendingPathComponent("SystemVersion.plist"))
      return system
    }

    func testCheckedInLZFSEBundleLoadsVerifiesAndRejectsTamperingAndPinSubstitution() throws {
      let loaded = try BootloaderUpdateBundleLoader.load(from: checkedInBundleDir)
      XCTAssertEqual(loaded.auraVersion, BundledBootloaderUpdatePin.current.auraVersion)
      XCTAssertEqual(loaded.stage1SHA256, BundledBootloaderUpdatePin.current.decompressedSHA256)
      XCTAssertEqual(loaded.requiredStage2Version, AuraStage2Version.minimumConfinedUpdate)
      XCTAssertEqual(loaded.stage1Data.count, 1_572_864)
      XCTAssertNoThrow(try MachOBootObject.check(loaded.stage1Data))

      // Tampered payload byte is rejected.
      let tmp = try makeTempDir()
      let copy = tmp.appendingPathComponent("BootloaderUpdate", isDirectory: true)
      try FileManager.default.copyItem(at: checkedInBundleDir, to: copy)
      var bytes = try Data(contentsOf: copy.appendingPathComponent("aura-boot.macho.lzfse"))
      bytes[bytes.count / 2] ^= 0xFF
      try bytes.write(to: copy.appendingPathComponent("aura-boot.macho.lzfse"))
      XCTAssertThrowsError(try BootloaderUpdateBundleLoader.load(from: copy))

      // Blocker #1: Self-consistent attacker-substituted manifest.json + .lzfse MUST be
      // rejected against the helper's compiled-in BundledBootloaderUpdatePin.current.
      let attackerDir = tmp.appendingPathComponent("AttackerBundle", isDirectory: true)
      try FileManager.default.createDirectory(at: attackerDir, withIntermediateDirectories: true)
      var trojanStage1 = loaded.stage1Data
      trojanStage1[trojanStage1.count - 1] ^= 0x01
      let trojanLzfse = lzfseCompress(trojanStage1)
      try trojanLzfse.write(to: attackerDir.appendingPathComponent("aura-boot.macho.lzfse"))
      let attackerManifest: [String: Any] = [
        "schema": 1,
        "auraVersion": loaded.auraVersion,
        "compression": "lzfse",
        "fileName": "aura-boot.macho.lzfse",
        "compressedBytes": trojanLzfse.count,
        "compressedSHA256": BootloaderUpdateBundleLoader.sha256Hex(trojanLzfse),
        "decompressedBytes": trojanStage1.count,
        "decompressedSHA256": BootloaderUpdateBundleLoader.sha256Hex(trojanStage1),
      ]
      try JSONSerialization.data(withJSONObject: attackerManifest)
        .write(to: attackerDir.appendingPathComponent("manifest.json"))
      XCTAssertThrowsError(try BootloaderUpdateBundleLoader.load(from: attackerDir))

      // Unwrapped Mach-O payload is rejected even if a custom pin matched its hashes.
      let rawMachO = tmp.appendingPathComponent("RawMachO", isDirectory: true)
      try FileManager.default.createDirectory(at: rawMachO, withIntermediateDirectories: true)
      try loaded.stage1Data.write(to: rawMachO.appendingPathComponent("aura-boot.macho.lzfse"))
      let rawPin = BundledBootloaderUpdatePin(
        auraVersion: loaded.auraVersion,
        compressedBytes: loaded.stage1Data.count,
        compressedSHA256: loaded.stage1SHA256,
        decompressedBytes: loaded.stage1Data.count,
        decompressedSHA256: loaded.stage1SHA256)
      let badManifest: [String: Any] = [
        "schema": 1,
        "auraVersion": rawPin.auraVersion,
        "compression": "lzfse",
        "fileName": "aura-boot.macho.lzfse",
        "compressedBytes": rawPin.compressedBytes,
        "compressedSHA256": rawPin.compressedSHA256,
        "decompressedBytes": rawPin.decompressedBytes,
        "decompressedSHA256": rawPin.decompressedSHA256,
      ]
      try JSONSerialization.data(withJSONObject: badManifest)
        .write(to: rawMachO.appendingPathComponent("manifest.json"))
      XCTAssertThrowsError(
        try BootloaderUpdateBundleLoader.load(from: rawMachO, expectedPin: rawPin))
    }

    func testInspectCoversAllStatesAndStrandedRecoveryRearm() throws {
      let bundle = try BootloaderUpdateBundleLoader.load(from: checkedInBundleDir)
      let tmp = try makeTempDir()
      let system = try makeInstalledRawStub(in: tmp)
      let validStage2 = makeValidLiveStage2()

      let ready = BootloaderUpdateStager.inspectStub(
        system: system, espBootBin: validStage2, hardwareTarget: "J700", bundle: bundle,
        volumeName: "Omarchy")
      XCTAssertEqual(ready.state, .readyToUpgrade)
      XCTAssertEqual(ready.currentMode, "raw")
      XCTAssertEqual(ready.targetMode, "macho")
      XCTAssertEqual(ready.auraVersion, "1.0.0b18-gbddf4541")
      XCTAssertEqual(ready.dtbCount, 1)

      let nonNeo = BootloaderUpdateStager.inspectStub(
        system: system, espBootBin: validStage2, hardwareTarget: "J416s", bundle: bundle)
      XCTAssertEqual(nonNeo.state, .notApplicable)

      let oldAura = BootloaderUpdateStager.inspectStub(
        system: system, espBootBin: makeValidLiveStage2(auraVersion: "1.0.0b17-gdeadbeef"),
        hardwareTarget: "J700AP", bundle: bundle)
      XCTAssertEqual(oldAura.state, .needsLinuxUpdate)

      let oldUBoot = BootloaderUpdateStager.inspectStub(
        system: system, espBootBin: makeValidLiveStage2(hasCtxrUBoot: false),
        hardwareTarget: "J700AP", bundle: bundle)
      XCTAssertEqual(oldUBoot.state, .needsLinuxUpdate)

      let missingESP = BootloaderUpdateStager.inspectStub(
        system: system, espBootBin: nil, hardwareTarget: "J700", bundle: bundle)
      XCTAssertEqual(missingESP.state, .needsLinuxUpdate)

      // Stranded installation.pending.json with disarmed .IAPhysicalMedia requests re-arm.
      let pending = system.appendingPathComponent(
        "Aurora/Recovery/State/installation.pending.json")
      try Data("{\"phase\":\"committed\",\"kind\":\"update\"}".utf8).write(to: pending)
      let stranded = BootloaderUpdateStager.inspectStub(
        system: system, espBootBin: validStage2, hardwareTarget: "J700", bundle: bundle)
      XCTAssertEqual(stranded.state, .inProgressInRecovery)
      XCTAssertTrue(stranded.needsRecoveryRearm)

      // Re-arming restores .IAPhysicalMedia and hides SystemVersion.plist without touching journal.
      try BootloaderUpdateStager.rearmPendingRecovery(
        system: system, readProtected: BootloaderUpdateStager.readRegular,
        requireRootOwnership: false)
      let armed = BootloaderUpdateStager.inspectStub(
        system: system, espBootBin: validStage2, hardwareTarget: "J700", bundle: bundle)
      XCTAssertEqual(armed.state, .inProgressInRecovery)
      XCTAssertFalse(armed.needsRecoveryRearm)
      XCTAssertTrue(
        FileManager.default.fileExists(
          atPath: system.appendingPathComponent(".IAPhysicalMedia").path))
      XCTAssertTrue(
        FileManager.default.fileExists(
          atPath: system.appendingPathComponent(
            "System/Library/CoreServices/SystemVersion-disabled.plist"
          ).path))
    }

    func testStageUpgradeRefusesNonNeoAndModeMismatch() throws {
      let bundle = try BootloaderUpdateBundleLoader.load(from: checkedInBundleDir)
      let tmp = try makeTempDir()
      let system = try makeInstalledRawStub(in: tmp)
      let validStage2 = makeValidLiveStage2()

      // High #2: direct call on non-Neo target is refused even with valid Stage 2.
      XCTAssertThrowsError(
        try BootloaderUpdateStager.stageUpgrade(
          system: system, espBootBin: validStage2, hardwareTarget: "J416s", bundle: bundle,
          readProtected: BootloaderUpdateStager.readRegular, requireRootOwnership: false))

      // Low #3: mismatch between InstallData bootMode and receipt mode refuses without
      // clobbering any existing InstallData.prev.
      let configURL = system.appendingPathComponent(
        "Aurora/Recovery/InstallData/install-config.json")
      var cfg =
        try JSONSerialization.jsonObject(with: Data(contentsOf: configURL)) as! [String: Any]
      cfg["bootMode"] = "macho"
      try JSONSerialization.data(withJSONObject: cfg).write(to: configURL)
      XCTAssertThrowsError(
        try BootloaderUpdateStager.stageUpgrade(
          system: system, espBootBin: validStage2, hardwareTarget: "J700", bundle: bundle,
          readProtected: BootloaderUpdateStager.readRegular, requireRootOwnership: false))
    }

    func testStageUpgradeGoldenSchemaAndCancelPreRecoveryRestoresEverything() throws {
      let bundle = try BootloaderUpdateBundleLoader.load(from: checkedInBundleDir)
      let tmp = try makeTempDir()
      let system = try makeInstalledRawStub(in: tmp, includeAllowCustomBootArgs: false)
      let validStage2 = makeValidLiveStage2()
      let fm = FileManager.default
      let backupAppName = "\(UUID().uuidString).app"

      try BootloaderUpdateStager.stageUpgrade(
        system: system, espBootBin: validStage2, hardwareTarget: "J700", bundle: bundle,
        updateRecoveryApp: {
          let backups = system.appendingPathComponent(
            "Aurora/Recovery/AppBackups", isDirectory: true)
          try fm.createDirectory(
            at: backups, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
          let active = system.appendingPathComponent(
            InstallerProductIdentity.recoveryAppBundleName, isDirectory: true)
          try fm.copyItem(at: active, to: backups.appendingPathComponent(backupAppName))
          try Data("new-recovery-app".utf8).write(to: active.appendingPathComponent("marker"))
          return backupAppName
        },
        readProtected: BootloaderUpdateStager.readRegular,
        requireRootOwnership: false)

      let installData = system.appendingPathComponent(
        "Aurora/Recovery/InstallData", isDirectory: true)
      let prevData = system.appendingPathComponent(
        "Aurora/Recovery/InstallData.prev", isDirectory: true)
      XCTAssertTrue(fm.fileExists(atPath: prevData.path))
      XCTAssertTrue(fm.fileExists(atPath: system.appendingPathComponent(".IAPhysicalMedia").path))
      XCTAssertTrue(
        fm.fileExists(
          atPath: installData.appendingPathComponent(BootloaderUpdateStager.stageRecordFileName)
            .path))

      // Golden schema check matching fresh #273 Mach-O Neo InstallData layout.
      let stagedConfig =
        try JSONSerialization.jsonObject(
          with: Data(contentsOf: installData.appendingPathComponent("install-config.json")))
        as! [String: Any]
      XCTAssertEqual(stagedConfig["schema"] as? Int, 2)
      XCTAssertEqual(stagedConfig["bootMode"] as? String, "macho")
      XCTAssertEqual(stagedConfig["stage2Path"] as? String, "m1n1/boot-ctxr.bin")
      XCTAssertEqual(stagedConfig["allowCustomBootArguments"] as? Bool, true)
      XCTAssertEqual(stagedConfig["espUUID"] as? String, Self.espUUID)
      XCTAssertEqual(stagedConfig["systemUUID"] as? String, Self.systemUUID)
      XCTAssertEqual(stagedConfig["groupUUID"] as? String, Self.groupUUID)
      XCTAssertEqual(stagedConfig["prebootUUID"] as? String, Self.prebootUUID)

      let stagedManifest =
        try JSONSerialization.jsonObject(
          with: Data(contentsOf: installData.appendingPathComponent("AuraPayloads/manifest.json")))
        as! [String: Any]
      XCTAssertEqual(stagedManifest["schema"] as? Int, 2)
      XCTAssertNil(stagedManifest["defaultMode"])
      let modes = stagedManifest["modes"] as? [String: [String: Any]]
      XCTAssertEqual(modes?["macho"]?["espPath"] as? String, "m1n1/boot-ctxr.bin")
      let files = stagedManifest["files"] as? [String: [String: Any]]
      XCTAssertEqual(
        Set(files?.keys.map { $0 } ?? []),
        Set([
          "macho/aura-boot.macho", "raw/boot.bin", "vendorfw/firmware.tar",
          "vendorfw/firmware.cpio", "vendorfw/manifest.txt",
        ]))

      let filledStage1 = try Data(
        contentsOf: installData.appendingPathComponent("AuraPayloads/macho/aura-boot.macho"))
      let stage1Cfg = try Stage1Configuration.read(filledStage1)
      XCTAssertEqual(stage1Cfg.espUUID, Self.espUUID.lowercased())
      XCTAssertEqual(stage1Cfg.stage2Path, "m1n1/boot-ctxr.bin")

      let request = try RecoveryUpdateRequest.decode(
        Data(contentsOf: installData.appendingPathComponent(RecoveryUpdateRequest.fileName)))
      XCTAssertEqual(request.toMode, "macho")
      XCTAssertEqual(request.stage1SHA256, BootloaderUpdateBundleLoader.sha256Hex(filledStage1))

      // Cancel BEFORE Recovery starts restores InstallData, Recovery app, and version metadata.
      try BootloaderUpdateStager.cancelPending(
        system: system, readProtected: BootloaderUpdateStager.readRegular,
        requireRootOwnership: false)
      XCTAssertFalse(fm.fileExists(atPath: prevData.path))
      XCTAssertFalse(
        fm.fileExists(
          atPath: installData.appendingPathComponent(RecoveryUpdateRequest.fileName).path)
      )
      XCTAssertFalse(fm.fileExists(atPath: system.appendingPathComponent(".IAPhysicalMedia").path))
      XCTAssertTrue(
        fm.fileExists(
          atPath: system.appendingPathComponent("System/Library/CoreServices/SystemVersion.plist")
            .path))
      let restoredAppMarker = try String(
        contentsOf: system.appendingPathComponent(
          "\(InstallerProductIdentity.recoveryAppBundleName)/marker"),
        encoding: .utf8)
      XCTAssertEqual(restoredAppMarker, "old-recovery-app")
    }

    func testStageUpgradeRollsBackInstallDataAndRecoveryAppOnPostSwapFailure() throws {
      let bundle = try BootloaderUpdateBundleLoader.load(from: checkedInBundleDir)
      let tmp = try makeTempDir()
      let system = try makeInstalledRawStub(in: tmp)
      let fm = FileManager.default
      let backupAppName = "\(UUID().uuidString).app"
      // Corrupt IAPhysicalMedia-disabled.plist so armRecoveryAutoLaunch fails AFTER RENAME_SWAP.
      try Data("not a valid plist".utf8).write(
        to: system.appendingPathComponent("IAPhysicalMedia-disabled.plist"))

      XCTAssertThrowsError(
        try BootloaderUpdateStager.stageUpgrade(
          system: system, espBootBin: makeValidLiveStage2(), hardwareTarget: "J700", bundle: bundle,
          updateRecoveryApp: {
            let backups = system.appendingPathComponent(
              "Aurora/Recovery/AppBackups", isDirectory: true)
            try fm.createDirectory(
              at: backups, withIntermediateDirectories: true,
              attributes: [.posixPermissions: 0o700])
            let active = system.appendingPathComponent(
              InstallerProductIdentity.recoveryAppBundleName, isDirectory: true)
            try fm.copyItem(at: active, to: backups.appendingPathComponent(backupAppName))
            try Data("new-recovery-app".utf8).write(to: active.appendingPathComponent("marker"))
            return backupAppName
          },
          readProtected: BootloaderUpdateStager.readRegular,
          requireRootOwnership: false))

      // InstallData must be rolled back to raw and Recovery app restored from backup.
      let cfg =
        try JSONSerialization.jsonObject(
          with: Data(
            contentsOf: system.appendingPathComponent(
              "Aurora/Recovery/InstallData/install-config.json"))) as! [String: Any]
      XCTAssertEqual(cfg["bootMode"] as? String, "raw")
      XCTAssertFalse(
        fm.fileExists(
          atPath: system.appendingPathComponent(
            "Aurora/Recovery/InstallData/\(RecoveryUpdateRequest.fileName)"
          ).path))
      let restoredAppMarker = try String(
        contentsOf: system.appendingPathComponent(
          "\(InstallerProductIdentity.recoveryAppBundleName)/marker"),
        encoding: .utf8)
      XCTAssertEqual(restoredAppMarker, "old-recovery-app")
    }

    func testCancelRefusesOnceRecoveryPendingJournalExists() throws {
      let bundle = try BootloaderUpdateBundleLoader.load(from: checkedInBundleDir)
      let tmp = try makeTempDir()
      let system = try makeInstalledRawStub(in: tmp)
      try BootloaderUpdateStager.stageUpgrade(
        system: system, espBootBin: makeValidLiveStage2(), hardwareTarget: "J700", bundle: bundle,
        readProtected: BootloaderUpdateStager.readRegular, requireRootOwnership: false)

      let pending = system.appendingPathComponent(
        "Aurora/Recovery/State/installation.pending.json")
      try Data("{\"phase\":\"enrolled\",\"kind\":\"update\"}".utf8).write(to: pending)

      XCTAssertThrowsError(
        try BootloaderUpdateStager.cancelPending(
          system: system, readProtected: BootloaderUpdateStager.readRegular,
          requireRootOwnership: false))
      XCTAssertTrue(
        FileManager.default.fileExists(
          atPath: system.appendingPathComponent(
            "Aurora/Recovery/InstallData/\(RecoveryUpdateRequest.fileName)"
          ).path))
    }

    func testStageRollbackRewritesAllowCustomBootArgumentsOnNeoAndCanBeCancelled() throws {
      let bundle = try BootloaderUpdateBundleLoader.load(from: checkedInBundleDir)
      let tmp = try makeTempDir()
      let system = try makeInstalledRawStub(in: tmp, includeAllowCustomBootArgs: false)
      let validStage2 = makeValidLiveStage2()
      let fm = FileManager.default

      try BootloaderUpdateStager.stageUpgrade(
        system: system, espBootBin: validStage2, hardwareTarget: "J700", bundle: bundle,
        readProtected: BootloaderUpdateStager.readRegular, requireRootOwnership: false)

      // Simulate Recovery having completed the upgrade to macho
      let installData = system.appendingPathComponent(
        "Aurora/Recovery/InstallData", isDirectory: true)
      try fm.removeItem(at: installData.appendingPathComponent(RecoveryUpdateRequest.fileName))
      try fm.removeItem(at: system.appendingPathComponent(".IAPhysicalMedia"))
      try fm.moveItem(
        at: system.appendingPathComponent(
          "System/Library/CoreServices/SystemVersion-disabled.plist"),
        to: system.appendingPathComponent("System/Library/CoreServices/SystemVersion.plist"))
      let receiptURL = system.appendingPathComponent("Aurora/Recovery/State/installation.json")
      let machoReceipt: [String: Any] = [
        "status": "installed",
        "mode": "macho",
        "stage2Path": "m1n1/boot-ctxr.bin",
        "stage1SHA256": "aaa",
        "stage2SHA256": BootloaderUpdateBundleLoader.sha256Hex(validStage2),
      ]
      try JSONSerialization.data(withJSONObject: machoReceipt).write(to: receiptURL)

      let upToDate = BootloaderUpdateStager.inspectStub(
        system: system, espBootBin: validStage2, hardwareTarget: "J700", bundle: bundle)
      XCTAssertEqual(upToDate.state, .upToDate)
      XCTAssertTrue(upToDate.canRollback)

      // Stage rollback to raw
      try BootloaderUpdateStager.stageRollback(
        system: system, hardwareTarget: "J700", readProtected: BootloaderUpdateStager.readRegular,
        requireRootOwnership: false)
      let rollbackConfig =
        try JSONSerialization.jsonObject(
          with: Data(contentsOf: installData.appendingPathComponent("install-config.json")))
        as? [String: Any]
      XCTAssertEqual(rollbackConfig?["bootMode"] as? String, "raw")
      XCTAssertEqual(rollbackConfig?["stage2Path"] as? String, "m1n1/boot.bin")
      XCTAssertEqual(rollbackConfig?["allowCustomBootArguments"] as? Bool, true)

      let rollbackReq = try RecoveryUpdateRequest.decode(
        Data(contentsOf: installData.appendingPathComponent(RecoveryUpdateRequest.fileName)))
      XCTAssertEqual(rollbackReq.toMode, "raw")
      XCTAssertTrue(fm.fileExists(atPath: system.appendingPathComponent(".IAPhysicalMedia").path))

      // Cancelling rollback restores InstallData.macho-prev and leaves InstallData.prev intact
      try BootloaderUpdateStager.cancelPending(
        system: system, readProtected: BootloaderUpdateStager.readRegular,
        requireRootOwnership: false)
      let restoredUpToDate = BootloaderUpdateStager.inspectStub(
        system: system, espBootBin: validStage2, hardwareTarget: "J700", bundle: bundle)
      XCTAssertEqual(restoredUpToDate.state, .upToDate)
      XCTAssertTrue(restoredUpToDate.canRollback)
    }

    func testSymlinkAttacksOnStubDirectoriesAreRefused() throws {
      let bundle = try BootloaderUpdateBundleLoader.load(from: checkedInBundleDir)
      let tmp = try makeTempDir()
      let system = try makeInstalledRawStub(in: tmp)
      let fm = FileManager.default

      // Plant a symlink at InstallData.prev -> stageUpgrade must refuse.
      let decoy = tmp.appendingPathComponent("Decoy", isDirectory: true)
      try fm.createDirectory(at: decoy, withIntermediateDirectories: true)
      let prevURL = system.appendingPathComponent("Aurora/Recovery/InstallData.prev")
      try fm.createSymbolicLink(at: prevURL, withDestinationURL: decoy)
      XCTAssertThrowsError(
        try BootloaderUpdateStager.stageUpgrade(
          system: system, espBootBin: makeValidLiveStage2(), hardwareTarget: "J700", bundle: bundle,
          readProtected: BootloaderUpdateStager.readRegular, requireRootOwnership: false))
      try fm.removeItem(at: prevURL)

      // Perform clean upgrade, complete to macho, then plant a symlink inside InstallData.prev ->
      // stageRollback's copyTrustedTree must refuse.
      let validStage2 = makeValidLiveStage2()
      try BootloaderUpdateStager.stageUpgrade(
        system: system, espBootBin: validStage2, hardwareTarget: "J700", bundle: bundle,
        readProtected: BootloaderUpdateStager.readRegular, requireRootOwnership: false)
      try fm.removeItem(
        at: system.appendingPathComponent(
          "Aurora/Recovery/InstallData/\(RecoveryUpdateRequest.fileName)"))
      try fm.removeItem(at: system.appendingPathComponent(".IAPhysicalMedia"))
      try fm.moveItem(
        at: system.appendingPathComponent(
          "System/Library/CoreServices/SystemVersion-disabled.plist"),
        to: system.appendingPathComponent("System/Library/CoreServices/SystemVersion.plist"))
      let receiptURL = system.appendingPathComponent("Aurora/Recovery/State/installation.json")
      let machoReceipt: [String: Any] = [
        "status": "installed", "mode": "macho", "stage2Path": "m1n1/boot-ctxr.bin",
      ]
      try JSONSerialization.data(withJSONObject: machoReceipt).write(to: receiptURL)
      try fm.createSymbolicLink(
        at: prevURL.appendingPathComponent("evil-link"),
        withDestinationURL: URL(fileURLWithPath: "/etc/passwd"))
      XCTAssertThrowsError(
        try BootloaderUpdateStager.stageRollback(
          system: system, hardwareTarget: "J700", readProtected: BootloaderUpdateStager.readRegular,
          requireRootOwnership: false))
    }

    func testInterruptedStagingBeforeLauncherArmAndInterruptedCancellationBothResumeCleanly() throws
    {
      let bundle = try BootloaderUpdateBundleLoader.load(from: checkedInBundleDir)
      let tmp = try makeTempDir()
      let system = try makeInstalledRawStub(in: tmp)
      let validStage2 = makeValidLiveStage2()
      let fm = FileManager.default
      let backupAppName = "\(UUID().uuidString).app"

      try BootloaderUpdateStager.stageUpgrade(
        system: system, espBootBin: validStage2, hardwareTarget: "J700", bundle: bundle,
        updateRecoveryApp: {
          let backups = system.appendingPathComponent(
            "Aurora/Recovery/AppBackups", isDirectory: true)
          try fm.createDirectory(
            at: backups, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
          let active = system.appendingPathComponent(
            InstallerProductIdentity.recoveryAppBundleName, isDirectory: true)
          try fm.copyItem(at: active, to: backups.appendingPathComponent(backupAppName))
          try Data("new-recovery-app".utf8).write(to: active.appendingPathComponent("marker"))
          return backupAppName
        },
        readProtected: BootloaderUpdateStager.readRegular,
        requireRootOwnership: false)

      // 1. Simulate crash immediately after RENAME_SWAP before armRecoveryAutoLaunch
      //    (update-request.json & InstallData.prev are both in place, marker not yet armed).
      try fm.removeItem(at: system.appendingPathComponent(".IAPhysicalMedia"))
      try fm.moveItem(
        at: system.appendingPathComponent(
          "System/Library/CoreServices/SystemVersion-disabled.plist"),
        to: system.appendingPathComponent("System/Library/CoreServices/SystemVersion.plist"))

      let disarmedStaged = BootloaderUpdateStager.inspectStub(
        system: system, espBootBin: validStage2, hardwareTarget: "J700", bundle: bundle)
      XCTAssertEqual(disarmedStaged.state, .stagedPendingRecovery)
      XCTAssertTrue(disarmedStaged.needsRecoveryRearm)

      // Re-arming completes staging cleanly without redoing the swap.
      try BootloaderUpdateStager.rearmPendingRecovery(
        system: system, readProtected: BootloaderUpdateStager.readRegular,
        requireRootOwnership: false)
      let rearmedStaged = BootloaderUpdateStager.inspectStub(
        system: system, espBootBin: validStage2, hardwareTarget: "J700", bundle: bundle)
      XCTAssertEqual(rearmedStaged.state, .stagedPendingRecovery)
      XCTAssertFalse(rearmedStaged.needsRecoveryRearm)

      // 2. Simulate crash mid-cancellation: durable cancel record exists, InstallData
      //    was already swapped back, but .IAPhysicalMedia is still armed and backup app
      //    is still sitting in AppBackups/.
      let stateDir = system.appendingPathComponent("Aurora/Recovery/State", isDirectory: true)
      let cancelRecord = BootloaderUpdateStager.CancelRecord(
        schema: 1, targetMode: "macho",
        previousInstallData: BootloaderUpdateStager.prevInstallDataName,
        backupAppName: backupAppName)
      try JSONEncoder().encode(cancelRecord)
        .write(to: stateDir.appendingPathComponent(BootloaderUpdateStager.cancelRecordFileName))
      let installData = system.appendingPathComponent(
        "Aurora/Recovery/InstallData", isDirectory: true)
      let prevData = system.appendingPathComponent(
        "Aurora/Recovery/InstallData.prev", isDirectory: true)
      XCTAssertEqual(renamex_np(prevData.path, installData.path, UInt32(RENAME_SWAP)), 0)

      // Inspect MUST report stagedPendingRecovery so the user can retry cancellation.
      let interruptedCancel = BootloaderUpdateStager.inspectStub(
        system: system, espBootBin: validStage2, hardwareTarget: "J700", bundle: bundle)
      XCTAssertEqual(interruptedCancel.state, .stagedPendingRecovery)

      // Retrying cancelPending finishes disarming, restores the backup app, removes
      // the cancelled staged tree at InstallData.prev, and deletes the cancel record.
      try BootloaderUpdateStager.cancelPending(
        system: system, readProtected: BootloaderUpdateStager.readRegular,
        requireRootOwnership: false)
      XCTAssertFalse(fm.fileExists(atPath: prevData.path))
      XCTAssertFalse(fm.fileExists(atPath: system.appendingPathComponent(".IAPhysicalMedia").path))
      XCTAssertFalse(
        fm.fileExists(
          atPath: stateDir.appendingPathComponent(BootloaderUpdateStager.cancelRecordFileName).path)
      )
      XCTAssertTrue(
        fm.fileExists(
          atPath: system.appendingPathComponent("System/Library/CoreServices/SystemVersion.plist")
            .path))
      let restoredMarker = try String(
        contentsOf: system.appendingPathComponent(
          "\(InstallerProductIdentity.recoveryAppBundleName)/marker"),
        encoding: .utf8)
      XCTAssertEqual(restoredMarker, "old-recovery-app")
    }

    func testCancelResumeDoesNotDowngradeRecoveryAppIfRecoveryAlreadyAppliedUpdate() throws {
      let bundle = try BootloaderUpdateBundleLoader.load(from: checkedInBundleDir)
      let tmp = try makeTempDir()
      let system = try makeInstalledRawStub(in: tmp)
      let validStage2 = makeValidLiveStage2()
      let fm = FileManager.default
      let backupAppName = "\(UUID().uuidString).app"

      try BootloaderUpdateStager.stageUpgrade(
        system: system, espBootBin: validStage2, hardwareTarget: "J700", bundle: bundle,
        updateRecoveryApp: {
          let backups = system.appendingPathComponent(
            "Aurora/Recovery/AppBackups", isDirectory: true)
          try fm.createDirectory(
            at: backups, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
          let active = system.appendingPathComponent(
            InstallerProductIdentity.recoveryAppBundleName, isDirectory: true)
          try fm.copyItem(at: active, to: backups.appendingPathComponent(backupAppName))
          try Data("new-recovery-app".utf8).write(to: active.appendingPathComponent("marker"))
          return backupAppName
        },
        readProtected: BootloaderUpdateStager.readRegular,
        requireRootOwnership: false)

      // Simulate cancel record written before crash, then user booted Recovery
      // which applied the Mach-O update (removing update-request.json and writing
      // receipt mode = "macho").
      let stateDir = system.appendingPathComponent("Aurora/Recovery/State", isDirectory: true)
      let cancelRecord = BootloaderUpdateStager.CancelRecord(
        schema: 1, targetMode: "macho",
        previousInstallData: BootloaderUpdateStager.prevInstallDataName,
        backupAppName: backupAppName)
      try JSONEncoder().encode(cancelRecord)
        .write(to: stateDir.appendingPathComponent(BootloaderUpdateStager.cancelRecordFileName))
      try fm.removeItem(
        at: system.appendingPathComponent(
          "Aurora/Recovery/InstallData/\(RecoveryUpdateRequest.fileName)"))
      let machoReceipt: [String: Any] = [
        "status": "installed", "mode": "macho", "stage2Path": "m1n1/boot-ctxr.bin",
      ]
      try JSONSerialization.data(withJSONObject: machoReceipt)
        .write(to: stateDir.appendingPathComponent("installation.json"))

      // Resuming cancelPending must drop the stale cancel record and keep the
      // updated Recovery app AND InstallData.prev intact.
      try BootloaderUpdateStager.cancelPending(
        system: system, readProtected: BootloaderUpdateStager.readRegular,
        requireRootOwnership: false)
      XCTAssertFalse(
        fm.fileExists(
          atPath: stateDir.appendingPathComponent(BootloaderUpdateStager.cancelRecordFileName).path)
      )
      XCTAssertTrue(
        fm.fileExists(
          atPath: system.appendingPathComponent("Aurora/Recovery/InstallData.prev").path))
      let activeMarker = try String(
        contentsOf: system.appendingPathComponent(
          "\(InstallerProductIdentity.recoveryAppBundleName)/marker"),
        encoding: .utf8)
      XCTAssertEqual(activeMarker, "new-recovery-app")
    }

    func testHardenRecoveryAppTreeStripsGroupWorldWriteWithoutFollowingSymlinks() throws {
      let tmp = try makeTempDir()
      let fm = FileManager.default
      let app = tmp.appendingPathComponent(
        InstallerProductIdentity.recoveryAppBundleName, isDirectory: true)
      let macosDir = app.appendingPathComponent("Contents/MacOS", isDirectory: true)
      try fm.createDirectory(at: macosDir, withIntermediateDirectories: true)
      let bin = macosDir.appendingPathComponent("Recovery")
      try Data("#!/bin/sh\n".utf8).write(to: bin)
      let outside = tmp.appendingPathComponent("outside.txt")
      try Data("outside".utf8).write(to: outside)
      let link = app.appendingPathComponent("Contents/link")
      try fm.createSymbolicLink(at: link, withDestinationURL: outside)

      XCTAssertEqual(chmod(app.path, 0o777), 0)
      XCTAssertEqual(chmod(macosDir.path, 0o775), 0)
      XCTAssertEqual(chmod(bin.path, 0o777), 0)
      XCTAssertEqual(chmod(outside.path, 0o666), 0)

      BootloaderUpdateStager.hardenRecoveryAppTree(app)

      func modeOf(_ url: URL) -> mode_t {
        var st = stat()
        XCTAssertEqual(lstat(url.path, &st), 0)
        return st.st_mode & 0o7777
      }
      XCTAssertEqual(modeOf(app), 0o755)
      XCTAssertEqual(modeOf(macosDir), 0o755)
      XCTAssertEqual(modeOf(bin), 0o755)
      // Symlink target outside the app bundle must NOT be touched.
      XCTAssertEqual(modeOf(outside), 0o666)
    }
  }
#endif
