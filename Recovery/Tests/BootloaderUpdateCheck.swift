import Compression
import Foundation

struct AccountSetupFailure: Error {
  let message: String
  init(_ message: String) { self.message = message }
}

@main struct BootloaderUpdateCheck {
  static func u32LE(_ value: UInt32) -> Data {
    withUnsafeBytes(of: value.littleEndian) { Data($0) }
  }

  static func u64LE(_ value: UInt64) -> Data {
    withUnsafeBytes(of: value.littleEndian) { Data($0) }
  }

  static func u32BE(_ value: UInt32) -> Data {
    withUnsafeBytes(of: value.bigEndian) { Data($0) }
  }

  static func makeFDT(totalSize: Int = 64) -> Data {
    var blob = Data()
    blob.append(contentsOf: [0xD0, 0x0D, 0xFE, 0xED])
    blob.append(u32BE(UInt32(totalSize)))
    blob.append(Data(repeating: 0xAA, count: totalSize - 8))
    return blob
  }

  static func gzipCompress(_ payload: Data, includeFName: Bool = false) -> Data {
    let source = [UInt8](payload)
    let dstCapacity = max(payload.count * 2 + 1024, 4096)
    let dst = UnsafeMutablePointer<UInt8>.allocate(capacity: dstCapacity)
    defer { dst.deallocate() }
    let compressedSize = source.withUnsafeBufferPointer { buf in
      compression_encode_buffer(
        dst, dstCapacity, buf.baseAddress!, buf.count, nil, COMPRESSION_ZLIB)
    }
    precondition(compressedSize > 0, "failed to raw-deflate test payload")
    var out = Data([0x1F, 0x8B, 0x08, includeFName ? 0x08 : 0x00, 0, 0, 0, 0, 0, 3])
    if includeFName {
      out.append(contentsOf: "u-boot-nodtb.bin".utf8)
      out.append(0)
    }
    out.append(dst, count: compressedSize)
    // 8-byte RFC 1952 trailer (CRC32 + ISIZE)
    out.append(u32LE(Stage1Configuration.crc32(source)))
    out.append(u32LE(UInt32(truncatingIfNeeded: source.count)))
    return out
  }

  static func makeLiveStage2(
    auraLoadVersion: UInt32 = 1,
    includeAuraLoad: Bool = true,
    auraVersion: String? = "1.0.0b18-gbddf4541",
    embedFdtMagicInAura: Bool = true,
    dtbCount: Int = 3,
    ubootPayload: Data = Data("u-boot binary aurora,ctxr-exec-window ok\0".utf8),
    gzipFName: Bool = true,
    m1n1ConfTail: Data = Data("chosen.bootargs=loglevel=3\n".utf8),
    extraPadding: Int = 0
  ) -> Data {
    let imageSize = 0x4000 + extraPadding
    var aura = Data(repeating: 0, count: imageSize)
    if includeAuraLoad {
      let headerOffset = MachOBootObject.loadHeaderOffset
      aura.replaceSubrange(headerOffset..<(headerOffset + 8), with: Data("AURALOAD".utf8))
      aura.replaceSubrange((headerOffset + 8)..<(headerOffset + 12), with: u32LE(auraLoadVersion))
      aura.replaceSubrange((headerOffset + 12)..<(headerOffset + 16), with: u32LE(7))
      aura.replaceSubrange(
        (headerOffset + 16)..<(headerOffset + 24), with: u64LE(UInt64(imageSize)))
    }
    if let auraVersion {
      let banner = Data(("##aura_ver##" + auraVersion + "\0").utf8)
      aura.replaceSubrange(0x1000..<(0x1000 + banner.count), with: banner)
    }
    if embedFdtMagicInAura {
      // Mirrors live aura m1n1.bin, which contains 0xd00dfeed in its own code.
      aura.replaceSubrange(0x1200..<0x1204, with: Data([0xD0, 0x0D, 0xFE, 0xED]))
    }
    var bundle = aura
    for index in 0..<dtbCount {
      bundle.append(makeFDT(totalSize: 64 + index * 16))
    }
    bundle.append(gzipCompress(ubootPayload, includeFName: gzipFName))
    bundle.append(m1n1ConfTail)
    return bundle
  }

  static func makeUnfilledStage1Block() -> Data {
    var data = Data(repeating: 0, count: 0x1000)
    let magic = Data("AURORA-S1-CFG01\0".utf8)
    data.replaceSubrange(0x200..<(0x200 + magic.count), with: magic)
    // Version = 1, all other fields zero (unfilled template)
    data.replaceSubrange((0x200 + magic.count)..<(0x200 + magic.count + 4), with: u32LE(1))
    return data
  }

  static func makeMachOStage1(
    auraVersion: String = "1.0.0b19-gtest",
    configBlockInTextExec: Bool = true
  ) -> Data {
    let base: UInt64 = 0xFFFF_FE00_0700_4000
    let segments: [(String, UInt64, UInt64)] = [
      ("__TEXT", 0, 0x4000),
      ("__TEXT_EXEC", 0x4000, 0x8000),
      ("__PRELINK_INFO", 0xC000, 0x4000),
      ("__LINKEDIT", 0x10000, 0x4000),
    ]
    var commands = Data()
    for (name, offset, size) in segments {
      var paddedName = Array(name.utf8)
      paddedName += [UInt8](repeating: 0, count: 16 - paddedName.count)
      commands.append(u32LE(0x19))
      commands.append(u32LE(72))
      commands.append(contentsOf: paddedName)
      commands.append(u64LE(base + offset))
      commands.append(u64LE(size))
      commands.append(u64LE(offset))
      commands.append(u64LE(size))
      commands.append(u32LE(1))
      commands.append(u32LE(1))
      commands.append(u32LE(0))
      commands.append(u32LE(0))
    }
    var registers = [UInt64](repeating: 0, count: 34)
    registers[32] = base + 0x4800
    commands.append(u32LE(5))
    commands.append(u32LE(UInt32(16 + 34 * 8)))
    commands.append(u32LE(6))
    commands.append(u32LE(0x44))
    for reg in registers { commands.append(u64LE(reg)) }

    var bytes = Data()
    bytes.append(u32LE(0xFEED_FACF))
    bytes.append(u32LE(0x0100_000C))
    bytes.append(u32LE(0xC000_0002))
    bytes.append(u32LE(12))
    bytes.append(u32LE(UInt32(segments.count + 1)))
    bytes.append(u32LE(UInt32(commands.count)))
    bytes.append(u32LE(0))
    bytes.append(u32LE(0))
    bytes.append(commands)
    bytes.append(Data(repeating: 0, count: 0x14000 - bytes.count))

    let banner = Data(("##aura_ver##" + auraVersion + "\0").utf8)
    bytes.replaceSubrange(0x5000..<(0x5000 + banner.count), with: banner)
    let magic = Data("AURORA-S1-CFG01\0".utf8)
    let cfgOffset = configBlockInTextExec ? 0x6000 : 0xC100
    bytes.replaceSubrange(cfgOffset..<(cfgOffset + magic.count), with: magic)
    bytes.replaceSubrange((cfgOffset + magic.count)..<(cfgOffset + magic.count + 4), with: u32LE(1))
    return bytes
  }

  static func main() throws {
    // 1. AuraStage2Version ordering & parsing
    let b17 = AuraStage2Version.parse("1.0.0b17-g0123abcd")!
    let b18 = AuraStage2Version.parse("1.0.0b18-gbddf4541")!
    let b19 = AuraStage2Version.parse("1.0.0b19")!
    let release = AuraStage2Version.parse("1.0.0")!
    let nextPatch = AuraStage2Version.parse("1.0.1-dirty")!
    let nextMinor = AuraStage2Version.parse("1.1.0b1")!
    precondition(
      b17 < b18 && b18 < b19 && b19 < release && release < nextPatch && nextPatch < nextMinor)
    precondition(b18 == AuraStage2Version.minimumConfinedUpdate)
    precondition(AuraStage2Version.parse("") == nil)
    precondition(AuraStage2Version.parse("1.0") == nil)
    precondition(AuraStage2Version.parse("1.0.0rc1") == nil)
    precondition(AuraStage2Version.parse("v1.0.0") == nil)

    // 2. LiveStage2Validator accepts valid b18 + embedded FDT magic + FNAME gzip + m1n1.conf tail
    let valid = makeLiveStage2()
    let inspected = try LiveStage2Validator.validateForConfinedMode(valid)
    precondition(inspected.auraVersion == b18)
    precondition(inspected.auraVersionRaw == "1.0.0b18-gbddf4541")
    precondition(inspected.dtbCount == 3)
    precondition(inspected.totalBytes == valid.count)

    // Accepts release version >= b18
    _ = try LiveStage2Validator.validateForConfinedMode(makeLiveStage2(auraVersion: "1.0.0"))

    // Rejects b17 (< b18 floor)
    do {
      _ = try LiveStage2Validator.validateForConfinedMode(
        makeLiveStage2(auraVersion: "1.0.0b17-gdeadbeef"))
      preconditionFailure("accepted 1.0.0b17")
    } catch let error as Stage2ValidationError {
      precondition(error == .auraUpdateRequired(found: "1.0.0b17-gdeadbeef"))
    }

    // Rejects legacy m1n1-aurora (no AURALOAD / no ##aura_ver##)
    do {
      _ = try LiveStage2Validator.validateForConfinedMode(
        makeLiveStage2(includeAuraLoad: false, auraVersion: nil))
      preconditionFailure("accepted legacy m1n1-aurora")
    } catch let error as Stage2ValidationError {
      precondition(error == .auraUpdateRequired(found: nil))
    }

    // Rejects AURALOAD version != 1
    do {
      _ = try LiveStage2Validator.validateForConfinedMode(makeLiveStage2(auraLoadVersion: 2))
      preconditionFailure("accepted AURALOAD v2")
    } catch Stage2ValidationError.malformedBundle {}

    // Rejects U-Boot lacking aurora,ctxr-exec-window
    do {
      _ = try LiveStage2Validator.validateForConfinedMode(
        makeLiveStage2(ubootPayload: Data("old u-boot without window support".utf8)))
      preconditionFailure("accepted U-Boot without aurora,ctxr-exec-window")
    } catch let error as Stage2ValidationError {
      precondition(error == .ubootUpdateRequired)
    }

    // Rejects > 16 MiB confined Stage 2
    let oversized = makeLiveStage2(extraPadding: Int(ExecuteWindow.auraSlot))
    do {
      _ = try LiveStage2Validator.validateForConfinedMode(oversized)
      preconditionFailure("accepted > 16 MiB Stage 2")
    } catch Stage2ValidationError.exceedsExecuteWindowSlot {}

    // Rejects missing DTBs
    do {
      _ = try LiveStage2Validator.validateForConfinedMode(makeLiveStage2(dtbCount: 0))
      preconditionFailure("accepted Stage 2 without DTBs")
    } catch Stage2ValidationError.malformedBundle {}

    // B3: Rejects mid-DEFLATE truncated gzip U-Boot stream cleanly without spinning
    let noTail = makeLiveStage2(m1n1ConfTail: Data())
    let truncated = Data(noTail.prefix(noTail.count - 25))
    do {
      _ = try LiveStage2Validator.validateForConfinedMode(truncated)
      preconditionFailure("accepted mid-DEFLATE truncated gzip U-Boot stream")
    } catch Stage2ValidationError.malformedBundle {}

    // Rejects missing gzip trailer (0 bytes remaining after DEFLATE)
    let missingTrailer = Data(noTail.prefix(noTail.count - 8))
    do {
      _ = try LiveStage2Validator.validateForConfinedMode(missingTrailer)
      preconditionFailure("accepted gzip U-Boot missing 8-byte trailer")
    } catch Stage2ValidationError.malformedBundle {}

    // Rejects partial gzip trailer (only 4 of 8 trailer bytes)
    let partialTrailer = Data(noTail.prefix(noTail.count - 4))
    do {
      _ = try LiveStage2Validator.validateForConfinedMode(partialTrailer)
      preconditionFailure("accepted gzip U-Boot with truncated trailer")
    } catch Stage2ValidationError.malformedBundle {}

    // Rejects corrupted CRC32 in gzip trailer (both without and with trailing m1n1 config)
    var badCRC = noTail
    badCRC[badCRC.count - 8] ^= 0x01
    do {
      _ = try LiveStage2Validator.validateForConfinedMode(badCRC)
      preconditionFailure("accepted gzip U-Boot with bad CRC32")
    } catch Stage2ValidationError.malformedBundle {}
    var badCRCWithTail = badCRC
    badCRCWithTail.append(Data("chosen.bootargs=loglevel=3\n".utf8))
    do {
      _ = try LiveStage2Validator.validateForConfinedMode(badCRCWithTail)
      preconditionFailure("accepted gzip U-Boot with bad CRC32 and trailing config")
    } catch Stage2ValidationError.malformedBundle {}

    // Rejects corrupted ISIZE in gzip trailer
    var badISIZE = noTail
    badISIZE[badISIZE.count - 1] ^= 0x01
    do {
      _ = try LiveStage2Validator.validateForConfinedMode(badISIZE)
      preconditionFailure("accepted gzip U-Boot with bad ISIZE")
    } catch Stage2ValidationError.malformedBundle {}

    // 3. Stage1Configuration.fill fills canonical lowercase UUID & passes Stage1Configuration.read
    let template = makeUnfilledStage1Block()
    let espUpper = "44444444-4444-4444-8444-444444444444"
    let filled = try Stage1Configuration.fill(
      template, espUUID: espUpper, stage2Path: "m1n1/boot-ctxr.bin")
    let parsed = try Stage1Configuration.read(filled)
    precondition(parsed.espUUID == espUpper.lowercased())
    precondition(parsed.stage2Path == "m1n1/boot-ctxr.bin")
    precondition(filled.count == template.count)

    // Rejects zero UUID and path traversal
    for badUUID in ["00000000-0000-0000-0000-000000000000", "not-a-uuid"] {
      do {
        _ = try Stage1Configuration.fill(
          template, espUUID: badUUID, stage2Path: "m1n1/boot-ctxr.bin")
        preconditionFailure("accepted bad UUID \(badUUID)")
      } catch is Stage1Configuration.Invalid {}
    }
    for badPath in ["", "../boot.bin", "m1n1/boot;bad", "m1n1\\boot.bin"] {
      do {
        _ = try Stage1Configuration.fill(template, espUUID: espUpper, stage2Path: badPath)
        preconditionFailure("accepted bad path \(badPath)")
      } catch is Stage1Configuration.Invalid {}
    }

    // 3b. Dynamic Stage 2 version floor from staged Mach-O Stage 1 + __TEXT_EXEC bounds on fill
    let machoB19 = makeMachOStage1(auraVersion: "1.0.0b19-gtest", configBlockInTextExec: true)
    let floorB19 = try LiveStage2Validator.requiredStage2Version(forMachOStage1: machoB19)
    precondition(floorB19 == AuraStage2Version(major: 1, minor: 0, patch: 0, beta: 19))
    do {
      _ = try LiveStage2Validator.validateForConfinedMode(valid, minimumVersion: floorB19)
      preconditionFailure("accepted b18 Stage 2 for b19 Stage 1")
    } catch let error as Stage2ValidationError {
      precondition(error == .auraUpdateRequired(found: "1.0.0b18-gbddf4541"))
    }
    let machoB17 = makeMachOStage1(auraVersion: "1.0.0b17-gtest", configBlockInTextExec: true)
    let floorClamped = try LiveStage2Validator.requiredStage2Version(forMachOStage1: machoB17)
    precondition(floorClamped == .minimumConfinedUpdate)
    let filledMachO = try Stage1Configuration.fill(
      machoB19, espUUID: espUpper, stage2Path: "m1n1/boot-ctxr.bin")
    let parsedMachO = try Stage1Configuration.read(filledMachO)
    precondition(parsedMachO.espUUID == espUpper.lowercased())
    let machoOutside = makeMachOStage1(configBlockInTextExec: false)
    do {
      _ = try Stage1Configuration.fill(
        machoOutside, espUUID: espUpper, stage2Path: "m1n1/boot-ctxr.bin")
      preconditionFailure("accepted Mach-O config block outside __TEXT_EXEC")
    } catch is Stage1Configuration.Invalid {}

    // 4. B1: Explicit update-request.json required; older receipts without mode/stage1SHA256 are never hijacked
    let shaA = String(repeating: "a", count: 64)
    let shaB = String(repeating: "b", count: 64)
    let shaC = String(repeating: "c", count: 64)
    let rawReceipt: [String: Any] = [
      "status": "installed", "mode": "raw", "stage1SHA256": shaA,
      "recoveryAccountRequired": false, "nestedVirtualization": true,
      "customFutureField": "preserve-me",
    ]
    let legacyReceiptMissingMode: [String: Any] = ["status": "installed"]
    let toMachoRequest = try RecoveryUpdateRequest.decode(
      JSONEncoder().encode(RecoveryUpdateRequest(toMode: "macho", stage1SHA256: shaB)))
    let toRawRequest = try RecoveryUpdateRequest.decode(
      JSONEncoder().encode(RecoveryUpdateRequest(toMode: "raw", stage1SHA256: shaA)))
    let sameModeNewShaRequest = try RecoveryUpdateRequest.decode(
      JSONEncoder().encode(RecoveryUpdateRequest(toMode: "raw", stage1SHA256: shaC)))

    // Without update-request.json, even a legacy receipt missing mode/stage1SHA256 NEVER enters update mode
    precondition(
      !RecoveryBootloaderUpdateState.isPendingUpdate(
        configuredMode: "macho", stagedStage1SHA256: shaB, receipt: legacyReceiptMissingMode,
        updateRequest: nil, pendingJournalKind: nil))
    precondition(
      !RecoveryBootloaderUpdateState.isPendingUpdate(
        configuredMode: "macho", stagedStage1SHA256: shaB, receipt: rawReceipt,
        updateRequest: nil, pendingJournalKind: nil))
    // With matching update-request.json -> enters update mode
    precondition(
      RecoveryBootloaderUpdateState.isPendingUpdate(
        configuredMode: "macho", stagedStage1SHA256: shaB, receipt: rawReceipt,
        updateRequest: toMachoRequest, pendingJournalKind: nil))
    // Mismatched update-request.json (wrong mode or wrong sha) -> refused
    precondition(
      !RecoveryBootloaderUpdateState.isPendingUpdate(
        configuredMode: "macho", stagedStage1SHA256: shaC, receipt: rawReceipt,
        updateRequest: toMachoRequest, pendingJournalKind: nil))
    // Already current even with leftover request -> false
    precondition(
      !RecoveryBootloaderUpdateState.isPendingUpdate(
        configuredMode: "raw", stagedStage1SHA256: shaA, receipt: rawReceipt,
        updateRequest: toRawRequest, pendingJournalKind: nil))
    // Same mode, newer Stage 1 hash with matching request -> update
    precondition(
      RecoveryBootloaderUpdateState.isPendingUpdate(
        configuredMode: "raw", stagedStage1SHA256: shaC, receipt: rawReceipt,
        updateRequest: sameModeNewShaRequest, pendingJournalKind: nil))
    // Rollback: macho receipt, raw config + matching raw request -> update
    let machoReceipt: [String: Any] = [
      "status": "installed", "mode": "macho", "stage1SHA256": shaB,
      "recoveryAccountRequired": true, "recoveryAccountDeferred": true,
    ]
    precondition(
      RecoveryBootloaderUpdateState.isPendingUpdate(
        configuredMode: "raw", stagedStage1SHA256: shaA, receipt: machoReceipt,
        updateRequest: toRawRequest, pendingJournalKind: nil))
    // Interrupted update journal ALWAYS routes to update even if update-request.json was already removed
    precondition(
      RecoveryBootloaderUpdateState.isPendingUpdate(
        configuredMode: "macho", stagedStage1SHA256: shaB, receipt: machoReceipt,
        updateRequest: nil, pendingJournalKind: .update))
    // Interrupted install journal NEVER routes to update
    precondition(
      !RecoveryBootloaderUpdateState.isPendingUpdate(
        configuredMode: "macho", stagedStage1SHA256: shaB, receipt: rawReceipt,
        updateRequest: toMachoRequest, pendingJournalKind: .install))
    // No receipt -> fresh install, not update
    precondition(
      !RecoveryBootloaderUpdateState.isPendingUpdate(
        configuredMode: "macho", stagedStage1SHA256: shaB, receipt: nil,
        updateRequest: toMachoRequest, pendingJournalKind: nil))

    // 5. Neo custom boot arguments guard (case-insensitive hw.target)
    try RecoveryBootloaderUpdateState.requireNeoCustomBootArguments(
      allowCustomBootArguments: true, hardwareTarget: "J700AP")
    try RecoveryBootloaderUpdateState.requireNeoCustomBootArguments(
      allowCustomBootArguments: false, hardwareTarget: "J616sAP")
    for target in ["j700ap", "J700AP"] {
      do {
        try RecoveryBootloaderUpdateState.requireNeoCustomBootArguments(
          allowCustomBootArguments: false, hardwareTarget: target)
        preconditionFailure("accepted Neo without custom boot arguments")
      } catch is RecoveryBootloaderUpdateState.PolicyError {}
    }

    // 6. Receipt preservation (including unknown fields & nestedVirtualization) & baseline manifest refresh
    let preservedFalse = RecoveryBootloaderUpdateState.updatedReceipt(
      previous: rawReceipt, mode: "macho", stage2Path: "m1n1/boot-ctxr.bin",
      stage1SHA256: shaB, stage2SHA256: "dddd", operationPath: "/op")
    precondition(preservedFalse["recoveryAccountRequired"] as? Bool == false)
    precondition(preservedFalse["recoveryAccountDeferred"] == nil)
    precondition(preservedFalse["nestedVirtualization"] as? Bool == true)
    precondition(preservedFalse["customFutureField"] as? String == "preserve-me")
    precondition(preservedFalse["mode"] as? String == "macho")

    let preservedTrue = RecoveryBootloaderUpdateState.updatedReceipt(
      previous: machoReceipt, mode: "raw", stage2Path: "m1n1/boot.bin",
      stage1SHA256: shaA, stage2SHA256: "eeee", operationPath: "/op2")
    precondition(preservedTrue["recoveryAccountRequired"] as? Bool == true)
    precondition(preservedTrue["recoveryAccountDeferred"] as? Bool == true)

    let oldManifest: [String: Any] = [
      "schema": 2,
      "modes": ["macho": ["espPath": "m1n1/boot-ctxr.bin"]],
      "vendorFirmware": ["vendorfw/firmware.tar"],
      "files": [
        "macho/aura-boot.macho": ["sha256": shaB, "bytes": 100],
        "raw/boot.bin": ["sha256": "old0", "bytes": 4],
      ],
    ]
    let refreshedNoDefault = try RecoveryBootloaderUpdateState.refreshedManifest(
      oldManifest, stage2Data: valid, mode: "macho", espStage2Path: "m1n1/boot-ctxr.bin")
    precondition(refreshedNoDefault["defaultMode"] == nil, "must not invent absent defaultMode key")
    let refreshedFiles = refreshedNoDefault["files"] as! [String: [String: Any]]
    precondition(
      refreshedFiles["raw/boot.bin"]?["sha256"] as? String == RecoveryDigest.sha256(valid))
    precondition(refreshedFiles["raw/boot.bin"]?["bytes"] as? Int == valid.count)
    precondition(refreshedFiles["macho/aura-boot.macho"]?["sha256"] as? String == shaB)
    var oldWithDefault = oldManifest
    oldWithDefault["defaultMode"] = "raw"
    let refreshedWithDefault = try RecoveryBootloaderUpdateState.refreshedManifest(
      oldWithDefault, stage2Data: valid, mode: "macho", espStage2Path: "m1n1/boot-ctxr.bin")
    precondition(refreshedWithDefault["defaultMode"] as? String == "macho")

    // 7. Transactional boot-ctxr.bin + baseline rollback when pre-enrollment fails
    let fm = FileManager.default
    let tmp = fm.temporaryDirectory.appendingPathComponent("bootloader-update-\(UUID().uuidString)")
    try fm.createDirectory(at: tmp, withIntermediateDirectories: true)
    defer { try? fm.removeItem(at: tmp) }
    let espBoot = tmp.appendingPathComponent("boot.bin")
    let espCtxr = tmp.appendingPathComponent("boot-ctxr.bin")
    let baseStage2 = tmp.appendingPathComponent("baseline-boot.bin")
    try valid.write(to: espBoot)
    try Data("old-4.5-m1n1".utf8).write(to: baseStage2)
    let tx = try RecoveryFileTransaction(
      directory: tmp.appendingPathComponent("tx"),
      files: [espCtxr, baseStage2], dataOnly: [espCtxr])
    try valid.write(to: espCtxr)
    try valid.write(to: baseStage2)
    try tx.restore()
    precondition(
      !fm.fileExists(atPath: espCtxr.path), "rollback must remove newly created boot-ctxr.bin")
    let restoredStage2 = try Data(contentsOf: baseStage2)
    let untouchedBoot = try Data(contentsOf: espBoot)
    precondition(restoredStage2 == Data("old-4.5-m1n1".utf8))
    precondition(untouchedBoot == valid, "live boot.bin must remain untouched")

    print(
      "PASS bootloader update core: aura_ver, AURALOAD v1, DTB+U-Boot CTXR validation, Stage 1 fill, pending/journal routing, Neo -nca guard, baseline refresh and rollback"
    )
  }
}
