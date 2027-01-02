#if os(macOS)
  import Foundation
  import RecoveryAccountCore

  /// Chip classification for the macOS 27.2 firmware upgrade; M1, M2, A18 Pro,
  /// and unknown chips are refused. All supported Macs share the existing `ESP1`.
  public enum FirmwareUpgradeChip: String, Codable, Equatable, Sendable {
    case t8122  // M3
    case t6030  // M3 Pro
    case t6031  // M3 Max (16-core)
    case t6032  // M3 Ultra
    case t6034  // M3 Max (14-core) — shared ESP1 with sidecar `omarchy/upgrade-272/boot.bin`
    case t8132  // M4
    case t6040  // M4 Pro
    case t6041  // M4 Max

    /// M4 family chips require the execute-window confined Stage 2 (`m1n1/boot-ctxr.bin`)
    /// and compressed Mach-O enrollment (`macho`); M3 chips use unpadded Mach-O (`macho-standard`).
    public var usesExecuteWindow: Bool {
      switch self {
      case .t8132, .t6040, .t6041:
        return true
      case .t8122, .t6030, .t6031, .t6032, .t6034:
        return false
      }
    }

    public var expectedStage2Path: String {
      if self == .t6034 { return "omarchy/upgrade-272/boot.bin" }
      return usesExecuteWindow ? "m1n1/boot-ctxr.bin" : "m1n1/boot.bin"
    }

    public var expectedRecoveryBootMode: RecoveryBootMode {
      usesExecuteWindow ? .macho : .standard
    }
  }

  /// Approved chip + board allowlist for the 27.2 upgrade.
  /// Normalizes `hw.targettype` the same way as `MacHostInspection`.
  public enum FirmwareUpgradeBoardPolicy {
    public static let refusedM1Chips: Set<String> = ["t8103", "t6000", "t6001", "t6002"]
    public static let refusedM2Chips: Set<String> = ["t8112", "t6020", "t6021", "t6022"]
    public static let refusedNeoChips: Set<String> = ["t8140"]

    /// Approved M3/M4 target boards (canonical lowercase `hw.targettype` matching
    /// `scripts/supported-models.json` without `"apple,"`) mapped to their chip.
    public static let approvedBoardChips: [String: FirmwareUpgradeChip] = [
      // M3 (t8122)
      "j504": .t8122,
      "j613": .t8122,
      "j615": .t8122,
      "j433": .t8122,
      "j434": .t8122,
      // M3 Pro (t6030)
      "j514s": .t6030,
      "j516s": .t6030,
      // M3 Max 16-core (t6031)
      "j514c": .t6031,
      "j516c": .t6031,
      // M3 Max 14-core (t6034)
      "j514m": .t6034,
      "j516m": .t6034,
      // M3 Ultra (t6032)
      "j575d": .t6032,
      // M4 (t8132)
      "j604": .t8132,
      "j713": .t8132,
      "j715": .t8132,
      "j773g": .t8132,
      "j623": .t8132,
      "j624": .t8132,
      // M4 Pro (t6040)
      "j614s": .t6040,
      "j616s": .t6040,
      "j773s": .t6040,
      // M4 Max (t6041)
      "j614c": .t6041,
      "j616c": .t6041,
      "j575c": .t6041,
    ]

    /// Normalizes `hw.targettype` identically to `MacHostInspection.swift:251`.
    public static func normalizeBoardTarget(_ rawBoard: String) -> String? {
      let lower = rawBoard.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
      let target = lower.hasPrefix("apple,") ? String(lower.dropFirst(6)) : lower
      guard !target.isEmpty,
        target.utf8.allSatisfy({ ($0 >= 48 && $0 <= 57) || ($0 >= 97 && $0 <= 122) })
      else { return nil }
      return target
    }

    /// Validates both chip ID and board target against the approved allowlist.
    public static func validate(
      chip rawChip: String,
      boardTarget rawBoard: String,
      approvedBoards: [String: FirmwareUpgradeChip] = approvedBoardChips
    ) throws -> FirmwareUpgradeChip {
      let chip = rawChip.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

      if refusedM1Chips.contains(chip) {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "This M1 Mac (\(chip)) is not eligible for the macOS 27.2 firmware upgrade (M1 stays on 13.5). Nothing was changed."
        )
      }
      if refusedM2Chips.contains(chip) {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "This M2 Mac (\(chip)) is not eligible for the macOS 27.2 firmware upgrade (M2 stays on 13.5). Nothing was changed."
        )
      }
      if refusedNeoChips.contains(chip) {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "MacBook Neo (\(chip)) is not eligible for this macOS 27.2 upgrade flow. Nothing was changed."
        )
      }
      guard let supportedChip = FirmwareUpgradeChip(rawValue: chip) else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Unsupported or unknown chip “\(rawChip)” (only approved M3 and M4 Macs are eligible). Nothing was changed."
        )
      }
      guard let board = normalizeBoardTarget(rawBoard),
        let expectedChip = approvedBoards[board],
        expectedChip == supportedChip
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "This Mac board (“\(rawBoard)”, chip \(chip)) is not on the approved list for the 27.2 firmware upgrade yet. Nothing was changed."
        )
      }
      return supportedChip
    }
  }

  public enum FirmwareUpgradeMode: String, Codable, Equatable, Sendable {
    case sharedESP = "shared-esp"
  }

  public enum OmarchyFirmwareUpgradeAction: String, Codable, Equatable, Sendable {
    case prepare
    case postRecovery = "post-recovery"
    case undo
    case restoreDefault = "restore-default"
  }

  /// Monotonic state machine for durable, UUID-bound resumption with zero
  /// automatic partition deletion. `stubCreated` stays a bare 1-volume APFS
  /// container until `populateStubAndRecovery` invokes `AppleStubBuilder`.
  public enum FirmwareUpgradePhase: String, Codable, Equatable, Sendable {
    case notStarted = "not-started"
    case macOSShrunkForStub = "macos-shrunk-for-stub"
    case stubCreated = "stub-created"
    case stubPopulated = "stub-populated"
    case recoveryArmed = "recovery-armed"
    case postRecoveryComplete = "post-recovery-complete"
  }

  /// Pure-Swift RFC 7693 BLAKE2b-512 implementation (unkeyed, 64-byte / 128-hex
  /// output matching `hashlib.blake2b(data).hexdigest()` and Limine's `#<hash>`).
  public enum BLAKE2b512 {
    private static let iv: [UInt64] = [
      0x6a09_e667_f3bc_c908, 0xbb67_ae85_84ca_a73b,
      0x3c6e_f372_fe94_f82b, 0xa54f_f53a_5f1d_36f1,
      0x510e_527f_ade6_82d1, 0x9b05_688c_2b3e_6c1f,
      0x1f83_d9ab_fb41_bd6b, 0x5be0_cd19_137e_2179,
    ]

    private static let sigma: [[Int]] = [
      [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
      [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
      [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
      [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
      [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
      [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
      [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
      [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
      [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
      [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    ]

    @inline(__always)
    private static func rotr64(_ x: UInt64, _ n: UInt64) -> UInt64 {
      (x &>> n) | (x &<< (64 &- n))
    }

    @inline(__always)
    private static func mix(
      _ v: inout [UInt64], _ a: Int, _ b: Int, _ c: Int, _ d: Int, _ x: UInt64, _ y: UInt64
    ) {
      v[a] = v[a] &+ v[b] &+ x
      v[d] = rotr64(v[d] ^ v[a], 32)
      v[c] = v[c] &+ v[d]
      v[b] = rotr64(v[b] ^ v[c], 24)
      v[a] = v[a] &+ v[b] &+ y
      v[d] = rotr64(v[d] ^ v[a], 16)
      v[c] = v[c] &+ v[d]
      v[b] = rotr64(v[b] ^ v[c], 63)
    }

    private static func compress(
      _ h: inout [UInt64], _ block: [UInt8], t0: UInt64, t1: UInt64, last: Bool
    ) {
      var m = [UInt64](repeating: 0, count: 16)
      for i in 0..<16 {
        let base = i * 8
        m[i] =
          UInt64(block[base])
          | (UInt64(block[base + 1]) << 8)
          | (UInt64(block[base + 2]) << 16)
          | (UInt64(block[base + 3]) << 24)
          | (UInt64(block[base + 4]) << 32)
          | (UInt64(block[base + 5]) << 40)
          | (UInt64(block[base + 6]) << 48)
          | (UInt64(block[base + 7]) << 56)
      }
      var v = [UInt64](repeating: 0, count: 16)
      for i in 0..<8 {
        v[i] = h[i]
        v[i + 8] = iv[i]
      }
      v[12] ^= t0
      v[13] ^= t1
      if last { v[14] = ~v[14] }

      for round in 0..<12 {
        let s = sigma[round % 10]
        mix(&v, 0, 4, 8, 12, m[s[0]], m[s[1]])
        mix(&v, 1, 5, 9, 13, m[s[2]], m[s[3]])
        mix(&v, 2, 6, 10, 14, m[s[4]], m[s[5]])
        mix(&v, 3, 7, 11, 15, m[s[6]], m[s[7]])
        mix(&v, 0, 5, 10, 15, m[s[8]], m[s[9]])
        mix(&v, 1, 6, 11, 12, m[s[10]], m[s[11]])
        mix(&v, 2, 7, 8, 13, m[s[12]], m[s[13]])
        mix(&v, 3, 4, 9, 14, m[s[14]], m[s[15]])
      }
      for i in 0..<8 {
        h[i] ^= v[i] ^ v[i + 8]
      }
    }

    public static func hexDigest(_ data: Data) -> String {
      var h = iv
      h[0] ^= 0x0101_0040  // fanout=1, depth=1, keylen=0, outlen=64
      let bytes = [UInt8](data)
      let total = bytes.count
      var offset = 0
      var t0: UInt64 = 0
      var t1: UInt64 = 0

      if total == 0 {
        compress(&h, [UInt8](repeating: 0, count: 128), t0: 0, t1: 0, last: true)
      } else {
        while offset + 128 < total {
          let chunk = Array(bytes[offset..<(offset + 128)])
          let (nextT0, overflow) = t0.addingReportingOverflow(128)
          t0 = nextT0
          if overflow { t1 &+= 1 }
          compress(&h, chunk, t0: t0, t1: t1, last: false)
          offset += 128
        }
        let rem = total - offset
        var lastBlock = [UInt8](repeating: 0, count: 128)
        lastBlock.replaceSubrange(0..<rem, with: bytes[offset..<total])
        let (nextT0, overflow) = t0.addingReportingOverflow(UInt64(rem))
        t0 = nextT0
        if overflow { t1 &+= 1 }
        compress(&h, lastBlock, t0: t0, t1: t1, last: true)
      }

      let hexDigits = Array("0123456789abcdef".utf8)
      var out = [UInt8]()
      out.reserveCapacity(128)
      for word in h {
        var w = word
        for _ in 0..<8 {
          let byte = UInt8(w & 0xFF)
          out.append(hexDigits[Int(byte >> 4)])
          out.append(hexDigits[Int(byte & 0x0F)])
          w >>= 8
        }
      }
      return String(decoding: out, as: UTF8.self)
    }
  }

  /// Linux readiness receipt at `ESP1/omarchy/upgrade-272-ready.json`, read
  /// strictly read-only by the macOS installer.
  public struct FirmwareUpgradeReadiness: Codable, Equatable, Sendable {
    public let schema: Int
    public let targetFirmware: String
    public let chip: String
    public let generatedAt: String?
    public let kernelVersion: String
    public let ubootVersion: String
    public let dwc3InUKI: Bool
    public let deepSleepRegressed: Bool
    public let touchIDOff: Bool?
    public let stage1Path: String
    public let stage1SHA256: String
    public let stage2Path: String
    public let stage2SHA256: String
    public let ukiPath: String
    public let ukiSHA256: String
    public let limineConfPath: String
    public let limineConfSHA256: String
    public let bootAA64Path: String
    public let bootAA64SHA256: String
    public let vendorfwTarSHA256: String
    public let vendorfwCpioSHA256: String
    public let vendorfwManifestSHA256: String
    public let vendorfwOptionalAsm2214SHA256: String?

    public init(
      schema: Int = 1,
      targetFirmware: String = "27.2",
      chip: String,
      generatedAt: String? = nil,
      kernelVersion: String,
      ubootVersion: String,
      dwc3InUKI: Bool = true,
      deepSleepRegressed: Bool = false,
      touchIDOff: Bool? = true,
      stage1Path: String = "omarchy/upgrade-272/aura-boot.macho",
      stage1SHA256: String,
      stage2Path: String,
      stage2SHA256: String,
      ukiPath: String = "EFI/Linux/omarchy_linux-aurora.efi",
      ukiSHA256: String,
      limineConfPath: String = "limine.conf",
      limineConfSHA256: String,
      bootAA64Path: String = "EFI/BOOT/BOOTAA64.EFI",
      bootAA64SHA256: String,
      vendorfwTarSHA256: String,
      vendorfwCpioSHA256: String,
      vendorfwManifestSHA256: String,
      vendorfwOptionalAsm2214SHA256: String? = nil
    ) {
      self.schema = schema
      self.targetFirmware = targetFirmware
      self.chip = chip
      self.generatedAt = generatedAt
      self.kernelVersion = kernelVersion
      self.ubootVersion = ubootVersion
      self.dwc3InUKI = dwc3InUKI
      self.deepSleepRegressed = deepSleepRegressed
      self.touchIDOff = touchIDOff
      self.stage1Path = stage1Path
      self.stage1SHA256 = stage1SHA256
      self.stage2Path = stage2Path
      self.stage2SHA256 = stage2SHA256
      self.ukiPath = ukiPath
      self.ukiSHA256 = ukiSHA256
      self.limineConfPath = limineConfPath
      self.limineConfSHA256 = limineConfSHA256
      self.bootAA64Path = bootAA64Path
      self.bootAA64SHA256 = bootAA64SHA256
      self.vendorfwTarSHA256 = vendorfwTarSHA256
      self.vendorfwCpioSHA256 = vendorfwCpioSHA256
      self.vendorfwManifestSHA256 = vendorfwManifestSHA256
      self.vendorfwOptionalAsm2214SHA256 = vendorfwOptionalAsm2214SHA256
    }
  }

  /// Strict UUID-bound Recovery settings file written at
  /// `Aurora/Recovery/InstallData/upgrade-config.json` (schema 1).
  public struct FirmwareUpgradeRecoveryConfig: Codable, Equatable, Sendable {
    public let schema: Int
    public let operation: String
    public let targetFirmware: String
    public let targetVolumeName: String
    public let targetSystemUUID: String
    public let targetGroupUUID: String
    public let targetPrebootUUID: String
    public let targetContainerUUID: String
    public let targetESPUUID: String
    public let oldVolumeName: String
    public let oldSystemUUID: String
    public let oldGroupUUID: String
    public let oldContainerUUID: String
    public let oldESPUUID: String
    public let sharedESP: Bool

    public static let expectedKeys: Set<String> = [
      "schema", "operation", "targetFirmware",
      "targetVolumeName", "targetSystemUUID", "targetGroupUUID",
      "targetPrebootUUID", "targetContainerUUID", "targetESPUUID",
      "oldVolumeName", "oldSystemUUID", "oldGroupUUID",
      "oldContainerUUID", "oldESPUUID", "sharedESP",
    ]

    public init(
      targetFirmware: String = "27.2",
      targetVolumeName: String,
      targetSystemUUID: String,
      targetGroupUUID: String,
      targetPrebootUUID: String,
      targetContainerUUID: String,
      targetESPUUID: String,
      oldVolumeName: String,
      oldSystemUUID: String,
      oldGroupUUID: String,
      oldContainerUUID: String,
      oldESPUUID: String,
      sharedESP: Bool = true
    ) throws {
      self.schema = 1
      self.operation = "upgrade"
      self.targetFirmware = targetFirmware
      self.targetVolumeName = targetVolumeName
      self.targetSystemUUID = targetSystemUUID.uppercased()
      self.targetGroupUUID = targetGroupUUID.uppercased()
      self.targetPrebootUUID = targetPrebootUUID.uppercased()
      self.targetContainerUUID = targetContainerUUID.uppercased()
      self.targetESPUUID = targetESPUUID.uppercased()
      self.oldVolumeName = oldVolumeName
      self.oldSystemUUID = oldSystemUUID.uppercased()
      self.oldGroupUUID = oldGroupUUID.uppercased()
      self.oldContainerUUID = oldContainerUUID.uppercased()
      self.oldESPUUID = oldESPUUID.uppercased()
      self.sharedESP = sharedESP
      try validate()
    }

    public func validate(
      macOSSystemUUID: String? = nil,
      macOSGroupUUID: String? = nil
    ) throws {
      guard schema == 1, operation == "upgrade", targetFirmware == "27.2" else {
        throw OmarchyFirmwareUpgradeFailure(
          message: "Invalid schema, operation, or targetFirmware in upgrade-config.json.")
      }
      let uuids = [
        targetSystemUUID, targetGroupUUID, targetPrebootUUID, targetContainerUUID, targetESPUUID,
        oldSystemUUID, oldGroupUUID, oldContainerUUID, oldESPUUID,
      ]
      for raw in uuids {
        guard let parsed = UUID(uuidString: raw), parsed.uuidString == raw,
          raw != "00000000-0000-0000-0000-000000000000"
        else {
          throw OmarchyFirmwareUpgradeFailure(
            message: "Invalid or non-canonical UUID in upgrade-config.json (\(raw)).")
        }
      }
      guard !targetVolumeName.isEmpty, !oldVolumeName.isEmpty,
        targetVolumeName.count <= 80, oldVolumeName.count <= 80,
        targetVolumeName != oldVolumeName,
        !targetVolumeName.contains("/"), !oldVolumeName.contains("/"),
        targetVolumeName.unicodeScalars.allSatisfy({ !CharacterSet.controlCharacters.contains($0) }
        ),
        oldVolumeName.unicodeScalars.allSatisfy({ !CharacterSet.controlCharacters.contains($0) })
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message: "Invalid or colliding volume names in upgrade-config.json.")
      }
      guard targetSystemUUID != oldSystemUUID,
        targetGroupUUID != oldGroupUUID,
        targetContainerUUID != oldContainerUUID
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message: "Target and old startup area UUIDs collide in upgrade-config.json.")
      }
      guard sharedESP, targetESPUUID == oldESPUUID else {
        throw OmarchyFirmwareUpgradeFailure(
          message: "Firmware upgrade requires sharedESP=true and targetESPUUID == oldESPUUID.")
      }
      if let macSys = macOSSystemUUID?.uppercased() {
        guard targetSystemUUID != macSys, oldSystemUUID != macSys else {
          throw OmarchyFirmwareUpgradeFailure(
            message: "upgrade-config.json system UUID collided with macOS system UUID.")
        }
      }
      if let macGrp = macOSGroupUUID?.uppercased() {
        guard targetGroupUUID != macGrp, oldGroupUUID != macGrp else {
          throw OmarchyFirmwareUpgradeFailure(
            message: "upgrade-config.json group UUID collided with macOS group UUID.")
        }
      }
    }

    public func encodedJSON() throws -> Data {
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
      return try encoder.encode(self)
    }
  }

  /// Raw bytes read strictly read-only from `ESP1` so macOS verifies Linux
  /// readiness, Stage 1 Mach-O, Stage 2, UKI, `limine.conf` BLAKE2b hash, and
  /// all required `vendorfw` files (`RecoveryBaseline.swift:9-10`) before any disk change.
  public struct FirmwareUpgradeReadinessFiles: Codable, Equatable, Sendable {
    public let readinessJSON: Data
    public let stage1Bytes: Data
    public let stage2Bytes: Data
    public let ukiBytes: Data
    public let limineConfBytes: Data
    public let bootAA64Bytes: Data
    public let vendorfwTarBytes: Data
    public let vendorfwCpioBytes: Data
    public let vendorfwManifestBytes: Data
    public let vendorfwOptionalAsm2214Bytes: Data?

    public init(
      readinessJSON: Data,
      stage1Bytes: Data,
      stage2Bytes: Data,
      ukiBytes: Data,
      limineConfBytes: Data,
      bootAA64Bytes: Data,
      vendorfwTarBytes: Data,
      vendorfwCpioBytes: Data,
      vendorfwManifestBytes: Data,
      vendorfwOptionalAsm2214Bytes: Data? = nil
    ) {
      self.readinessJSON = readinessJSON
      self.stage1Bytes = stage1Bytes
      self.stage2Bytes = stage2Bytes
      self.ukiBytes = ukiBytes
      self.limineConfBytes = limineConfBytes
      self.bootAA64Bytes = bootAA64Bytes
      self.vendorfwTarBytes = vendorfwTarBytes
      self.vendorfwCpioBytes = vendorfwCpioBytes
      self.vendorfwManifestBytes = vendorfwManifestBytes
      self.vendorfwOptionalAsm2214Bytes = vendorfwOptionalAsm2214Bytes
    }
  }

  /// Pure-Swift verifier for `ESP1/omarchy/upgrade-272-ready.json` and every
  /// referenced `ESP1` file. Fails closed before any disk write.
  public enum FirmwareUpgradeReadinessVerifier {
    public static let readinessRelativePath = ["omarchy", "upgrade-272-ready.json"]
    public static let minimumKernelVersion = "7.3.0-24"
    public static let minimumUBootAurora = 13
    public static let maxConfinedStage2Bytes = 16 << 20
    public static let optionalAsm2214Path = "vendorfw/u-boot/asmedia/asm2214a-apple.bin"

    public static func kernelReleaseNumber(_ version: String) -> UInt64? {
      let trimmed = version.trimmingCharacters(in: .whitespacesAndNewlines)
      if (try? NSRegularExpression(pattern: #"^[0-9.]+-0*1-"#)
        .firstMatch(in: trimmed, range: NSRange(trimmed.startIndex..., in: trimmed))) != nil
      {
        return nil
      }
      guard
        let match = try? NSRegularExpression(
          pattern: #"^([0-9]+)\.([0-9]+)\.([0-9]+)-([0-9]+)(-|$)"#
        )
        .firstMatch(in: trimmed, range: NSRange(trimmed.startIndex..., in: trimmed)),
        let r1 = Range(match.range(at: 1), in: trimmed),
        let r2 = Range(match.range(at: 2), in: trimmed),
        let r3 = Range(match.range(at: 3), in: trimmed),
        let r4 = Range(match.range(at: 4), in: trimmed),
        let major = UInt64(trimmed[r1]),
        let minor = UInt64(trimmed[r2]),
        let patch = UInt64(trimmed[r3]),
        let rel = UInt64(trimmed[r4])
      else { return nil }
      return (((major * 1000 + minor) * 1000 + patch) * 100_000) + rel
    }

    public static func isUBootReady(_ version: String) -> Bool {
      let trimmed = version.trimmingCharacters(in: .whitespacesAndNewlines)
      if let match = try? NSRegularExpression(pattern: #"^([0-9]+)\.([0-9]+)\.aurora([0-9]+)"#)
        .firstMatch(in: trimmed, range: NSRange(trimmed.startIndex..., in: trimmed)),
        let rY = Range(match.range(at: 1), in: trimmed),
        let rM = Range(match.range(at: 2), in: trimmed),
        let rR = Range(match.range(at: 3), in: trimmed),
        let year = Int(trimmed[rY]),
        let month = Int(trimmed[rM]),
        let rev = Int(trimmed[rR])
      {
        if year > 2026 || (year == 2026 && month >= 8) { return true }
        return year == 2026 && month == 7 && rev >= minimumUBootAurora
      }
      if let match = try? NSRegularExpression(pattern: #"aurora([0-9]+)"#)
        .firstMatch(in: trimmed, range: NSRange(trimmed.startIndex..., in: trimmed)),
        let rR = Range(match.range(at: 1), in: trimmed),
        let rev = Int(trimmed[rR])
      {
        return rev >= minimumUBootAurora
      }
      return false
    }

    public static func extractPEUname(from uki: Data) -> String? {
      let bytes = [UInt8](uki)
      guard bytes.count >= 64, bytes[0] == 0x4D, bytes[1] == 0x5A else { return nil }
      func u16(_ at: Int) -> Int { Int(bytes[at]) | (Int(bytes[at + 1]) << 8) }
      func u32(_ at: Int) -> Int {
        Int(bytes[at]) | (Int(bytes[at + 1]) << 8)
          | (Int(bytes[at + 2]) << 16) | (Int(bytes[at + 3]) << 24)
      }
      let peOff = u32(0x3C)
      guard peOff >= 0, peOff + 24 <= bytes.count,
        bytes[peOff] == 0x50, bytes[peOff + 1] == 0x45,
        bytes[peOff + 2] == 0, bytes[peOff + 3] == 0
      else { return nil }
      let numSections = u16(peOff + 6)
      let optHeaderSize = u16(peOff + 20)
      let secOff = peOff + 24 + optHeaderSize
      for i in 0..<numSections {
        let off = secOff + i * 40
        guard off + 40 <= bytes.count else { break }
        let nameSlice = bytes[off..<(off + 8)].prefix { $0 != 0 }
        if String(decoding: nameSlice, as: UTF8.self) == ".uname" {
          let vsz = u32(off + 8)
          let rsz = u32(off + 16)
          let rptr = u32(off + 20)
          let count = vsz > 0 ? min(vsz, rsz) : rsz
          guard rptr >= 0, count > 0, rptr + count <= bytes.count else { return nil }
          let raw = bytes[rptr..<(rptr + count)].prefix { $0 != 0 }
          let text = String(decoding: raw, as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
          return text.isEmpty ? nil : text
        }
      }
      return nil
    }

    public static func verify(
      _ files: FirmwareUpgradeReadinessFiles,
      chip: FirmwareUpgradeChip,
      espUUID: String
    ) throws -> FirmwareUpgradeReadiness {
      let updateHint =
        "Update Omarchy first, restart once, and then reopen Upgrade Firmware in macOS. Nothing was changed."
      let readiness: FirmwareUpgradeReadiness
      do {
        readiness = try JSONDecoder().decode(
          FirmwareUpgradeReadiness.self, from: files.readinessJSON)
      } catch {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Omarchy’s 27.2 readiness record on the EFI partition is unreadable. \(updateHint)"
        )
      }
      guard readiness.schema == 1, readiness.targetFirmware == "27.2" else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Unsupported 27.2 readiness record (schema \(readiness.schema), target \(readiness.targetFirmware)). \(updateHint)"
        )
      }
      guard readiness.chip.lowercased() == chip.rawValue else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Readiness record chip (\(readiness.chip)) does not match this Mac (\(chip.rawValue)). \(updateHint)"
        )
      }
      guard let minKNum = kernelReleaseNumber(minimumKernelVersion),
        let gotKNum = kernelReleaseNumber(readiness.kernelVersion),
        gotKNum >= minKNum
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Omarchy’s kernel (\(readiness.kernelVersion)) is older than \(minimumKernelVersion). \(updateHint)"
        )
      }
      guard isUBootReady(readiness.ubootVersion) else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Omarchy’s U-Boot (\(readiness.ubootVersion)) is older than aurora\(minimumUBootAurora). \(updateHint)"
        )
      }
      guard readiness.dwc3InUKI else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Omarchy’s boot image does not yet include the USB driver (dwc3-apple). \(updateHint)"
        )
      }
      guard !readiness.deepSleepRegressed else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Moving to 27.2 would drop default deep sleep on this Mac until Omarchy’s sleep table is updated. \(updateHint)"
        )
      }
      switch readiness.touchIDOff {
      case true:
        break
      case false:
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Touch ID is set up in Omarchy, which is not supported by the 27.2 upgrade yet. Nothing was changed."
        )
      case nil:
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Omarchy’s 27.2 readiness record is from an older preparation that does not confirm Touch ID is off. \(updateHint)"
        )
      }
      guard readiness.stage2Path == chip.expectedStage2Path else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Omarchy staged Stage 2 at “\(readiness.stage2Path)”, expected “\(chip.expectedStage2Path)” for \(chip.rawValue). \(updateHint)"
        )
      }
      func isSafeRelativePath(_ path: String) -> Bool {
        !path.isEmpty && !path.hasPrefix("/") && !path.contains("..") && !path.contains("\\")
          && path.split(separator: "/", omittingEmptySubsequences: false).allSatisfy {
            !$0.isEmpty && $0 != "." && $0 != ".."
          }
      }
      guard isSafeRelativePath(readiness.stage1Path),
        isSafeRelativePath(readiness.stage2Path),
        isSafeRelativePath(readiness.ukiPath),
        isSafeRelativePath(readiness.limineConfPath),
        isSafeRelativePath(readiness.bootAA64Path)
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message: "Omarchy’s readiness record contains an invalid file path. \(updateHint)"
        )
      }

      // Independently verify SHA-256 of EVERY required ESP1 file.
      var checks: [(String, Data, String)] = [
        (readiness.stage1Path, files.stage1Bytes, readiness.stage1SHA256),
        (readiness.stage2Path, files.stage2Bytes, readiness.stage2SHA256),
        (readiness.ukiPath, files.ukiBytes, readiness.ukiSHA256),
        (readiness.limineConfPath, files.limineConfBytes, readiness.limineConfSHA256),
        (readiness.bootAA64Path, files.bootAA64Bytes, readiness.bootAA64SHA256),
        ("vendorfw/firmware.tar", files.vendorfwTarBytes, readiness.vendorfwTarSHA256),
        ("vendorfw/firmware.cpio", files.vendorfwCpioBytes, readiness.vendorfwCpioSHA256),
        ("vendorfw/manifest.txt", files.vendorfwManifestBytes, readiness.vendorfwManifestSHA256),
      ]
      if let optHash = readiness.vendorfwOptionalAsm2214SHA256 {
        checks.append(
          (optionalAsm2214Path, files.vendorfwOptionalAsm2214Bytes ?? Data(), optHash))
      }
      for (label, data, expectedHex) in checks {
        guard !data.isEmpty,
          SHA256Digest(hexadecimal: expectedHex) != nil,
          SHA256Digest(hashing: data).hexadecimal == expectedHex
        else {
          throw OmarchyFirmwareUpgradeFailure(
            message:
              "EFI file “\(label)” is missing or does not match Omarchy’s 27.2 readiness record. \(updateHint)"
          )
        }
      }

      // Validate Mach-O Stage 1 boot object AND dry-run fill its config block BEFORE any disk write!
      do {
        try MachOBootObject.check(files.stage1Bytes)
        let filledPreview = try Stage1BootObjectBuilder.fillMachOStage1(
          image: files.stage1Bytes,
          espUUID: espUUID.lowercased(),
          stage2Path: readiness.stage2Path
        )
        let parsed = try Stage1Configuration.read(filledPreview)
        guard parsed.espUUID == espUUID.lowercased(),
          parsed.stage2Path == readiness.stage2Path
        else {
          throw OmarchyFirmwareUpgradeFailure(
            message: "Stage 1 configuration readback mismatch before disk changes. \(updateHint)")
        }
      } catch let failure as OmarchyFirmwareUpgradeFailure {
        throw failure
      } catch {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Stage 1 boot object “\(readiness.stage1Path)” on the EFI partition is invalid (\(error.localizedDescription)). \(updateHint)"
        )
      }

      // Independently verify PE .uname inside the UKI binary itself.
      guard let peUname = extractPEUname(from: files.ukiBytes),
        peUname == readiness.kernelVersion,
        let peKNum = kernelReleaseNumber(peUname),
        peKNum >= minKNum
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "The UKI on the EFI partition does not match verified kernel \(readiness.kernelVersion) (>= \(minimumKernelVersion)). \(updateHint)"
        )
      }

      // On execute-window Macs (M4+), confirm confined Stage 2 fits <= 16 MiB and carries CTXR U-Boot.
      if chip.usesExecuteWindow {
        guard files.stage2Bytes.count <= maxConfinedStage2Bytes else {
          throw OmarchyFirmwareUpgradeFailure(
            message:
              "Stage 2 “\(readiness.stage2Path)” exceeds the 16 MiB execute-window limit. \(updateHint)"
          )
        }
        guard files.stage2Bytes.range(of: Data("aurora,ctxr-exec-window".utf8)) != nil else {
          throw OmarchyFirmwareUpgradeFailure(
            message:
              "Stage 2 “\(readiness.stage2Path)” does not contain aurora,ctxr-exec-window (need uboot-aurora >= aurora\(minimumUBootAurora)). \(updateHint)"
          )
        }
      }

      // Compute the ACTUAL BLAKE2b-512 hash of the UKI and verify limine.conf pins it!
      let actualBlake2b = BLAKE2b512.hexDigest(files.ukiBytes)
      let limineLower = String(decoding: files.limineConfBytes, as: UTF8.self).lowercased()
      let expectedPin = "boot():/\(readiness.ukiPath.lowercased())#\(actualBlake2b)"
      guard limineLower.contains(expectedPin) else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "limine.conf on the EFI partition does not match the BLAKE2b-512 hash of “\(readiness.ukiPath)”. \(updateHint)"
        )
      }

      return readiness
    }
  }

  /// Root-owned durable journal stored in `/var/db/<appIdentifier>/firmware-upgrade-272.json`.
  public struct FirmwareUpgradeJournal: Codable, Equatable, Sendable {
    public let schema: Int
    public let mode: FirmwareUpgradeMode
    public let boardTarget: String
    public let chip: String
    public let macOSStoreUUID: String
    public let macOSContainerUUID: String
    public let macOSVGID: String
    public let macOSOriginalBytes: UInt64
    public let oldStubName: String
    public let oldStubPartUUID: String
    public let oldStubContainerUUID: String
    public let oldStubVGID: String
    public let oldESPUUID: String
    public let linuxPartUUIDs: [String]
    public let upgradeStubName: String
    public var phase: FirmwareUpgradePhase
    public var stubPartUUID: String?
    public var stubContainerUUID: String?
    public var stubVGID: String?
    public var stubSystemUUID: String?
    public var stubPrebootUUID: String?
    public var stubPopulated: Bool
    public var recoveryArmed: Bool
    public var priorDefaultGroupUUID: String?
    /// Persisted as `true` BEFORE running the first `bless --setBoot` on
    /// `Omarchy 27.2`, and cleared to `false` only after restoring and reading
    /// back `priorDefaultGroupUUID`. A second run repairs the default first.
    public var needsDefaultRestore: Bool

    public init(
      schema: Int = 1,
      mode: FirmwareUpgradeMode = .sharedESP,
      boardTarget: String,
      chip: String,
      macOSStoreUUID: String,
      macOSContainerUUID: String,
      macOSVGID: String,
      macOSOriginalBytes: UInt64,
      oldStubName: String,
      oldStubPartUUID: String,
      oldStubContainerUUID: String,
      oldStubVGID: String,
      oldESPUUID: String,
      linuxPartUUIDs: [String],
      upgradeStubName: String = "Omarchy 27.2",
      phase: FirmwareUpgradePhase = .notStarted,
      stubPartUUID: String? = nil,
      stubContainerUUID: String? = nil,
      stubVGID: String? = nil,
      stubSystemUUID: String? = nil,
      stubPrebootUUID: String? = nil,
      stubPopulated: Bool = false,
      recoveryArmed: Bool = false,
      priorDefaultGroupUUID: String? = nil,
      needsDefaultRestore: Bool = false
    ) {
      self.schema = schema
      self.mode = mode
      self.boardTarget = boardTarget
      self.chip = chip
      self.macOSStoreUUID = macOSStoreUUID
      self.macOSContainerUUID = macOSContainerUUID
      self.macOSVGID = macOSVGID
      self.macOSOriginalBytes = macOSOriginalBytes
      self.oldStubName = oldStubName
      self.oldStubPartUUID = oldStubPartUUID
      self.oldStubContainerUUID = oldStubContainerUUID
      self.oldStubVGID = oldStubVGID
      self.oldESPUUID = oldESPUUID
      self.linuxPartUUIDs = linuxPartUUIDs
      self.upgradeStubName = upgradeStubName
      self.phase = phase
      self.stubPartUUID = stubPartUUID
      self.stubContainerUUID = stubContainerUUID
      self.stubVGID = stubVGID
      self.stubSystemUUID = stubSystemUUID
      self.stubPrebootUUID = stubPrebootUUID
      self.stubPopulated = stubPopulated
      self.recoveryArmed = recoveryArmed
      self.priorDefaultGroupUUID = priorDefaultGroupUUID
      self.needsDefaultRestore = needsDefaultRestore
    }

    public init(from decoder: any Decoder) throws {
      let c = try decoder.container(keyedBy: CodingKeys.self)
      schema = try c.decode(Int.self, forKey: .schema)
      mode = try c.decode(FirmwareUpgradeMode.self, forKey: .mode)
      boardTarget = try c.decode(String.self, forKey: .boardTarget)
      chip = try c.decode(String.self, forKey: .chip)
      macOSStoreUUID = try c.decode(String.self, forKey: .macOSStoreUUID)
      macOSContainerUUID = try c.decode(String.self, forKey: .macOSContainerUUID)
      macOSVGID = try c.decode(String.self, forKey: .macOSVGID)
      macOSOriginalBytes = try c.decode(UInt64.self, forKey: .macOSOriginalBytes)
      oldStubName = try c.decode(String.self, forKey: .oldStubName)
      oldStubPartUUID = try c.decode(String.self, forKey: .oldStubPartUUID)
      oldStubContainerUUID = try c.decode(String.self, forKey: .oldStubContainerUUID)
      oldStubVGID = try c.decode(String.self, forKey: .oldStubVGID)
      oldESPUUID = try c.decode(String.self, forKey: .oldESPUUID)
      linuxPartUUIDs = try c.decode([String].self, forKey: .linuxPartUUIDs)
      upgradeStubName = try c.decode(String.self, forKey: .upgradeStubName)
      phase = try c.decode(FirmwareUpgradePhase.self, forKey: .phase)
      stubPartUUID = try c.decodeIfPresent(String.self, forKey: .stubPartUUID)
      stubContainerUUID = try c.decodeIfPresent(String.self, forKey: .stubContainerUUID)
      stubVGID = try c.decodeIfPresent(String.self, forKey: .stubVGID)
      stubSystemUUID = try c.decodeIfPresent(String.self, forKey: .stubSystemUUID)
      stubPrebootUUID = try c.decodeIfPresent(String.self, forKey: .stubPrebootUUID)
      stubPopulated = try c.decode(Bool.self, forKey: .stubPopulated)
      recoveryArmed = try c.decode(Bool.self, forKey: .recoveryArmed)
      priorDefaultGroupUUID = try c.decodeIfPresent(String.self, forKey: .priorDefaultGroupUUID)
      needsDefaultRestore = try c.decodeIfPresent(Bool.self, forKey: .needsDefaultRestore) ?? false
    }
  }

  public struct OmarchyFirmwareUpgradeChange: Codable, Equatable, Sendable, Identifiable {
    public let title: String
    public let detail: String
    public let bytes: UInt64
    public var id: String { "\(title):\(detail)" }

    public init(title: String, detail: String, bytes: UInt64) {
      self.title = title
      self.detail = detail
      self.bytes = bytes
    }
  }

  public struct OmarchyFirmwareUpgradeTicket: Codable, Equatable, Sendable {
    public let id: UUID
    public let action: OmarchyFirmwareUpgradeAction
    public let mode: FirmwareUpgradeMode
    public let isResume: Bool
    public let canUndo: Bool
    public let waitingForRecovery: Bool
    public let boardTarget: String
    public let chip: String
    public let macOSVersion: String
    public let currentOmarchyFirmware: String
    public let targetFirmware: String
    public let macOSName: String
    public let oldStubName: String
    public let upgradeStubName: String
    public let spaceRequiredBytes: UInt64
    public let macOSBytesBefore: UInt64
    public let macOSBytesAfter: UInt64
    public let plannedChanges: [OmarchyFirmwareUpgradeChange]
    public let untouchedGuarantees: [String]
    public let handoffInstructions: [String]
    public let summary: String

    public init(
      id: UUID,
      action: OmarchyFirmwareUpgradeAction,
      mode: FirmwareUpgradeMode = .sharedESP,
      isResume: Bool,
      canUndo: Bool = false,
      waitingForRecovery: Bool = false,
      boardTarget: String,
      chip: String,
      macOSVersion: String,
      currentOmarchyFirmware: String,
      targetFirmware: String = "27.2",
      macOSName: String,
      oldStubName: String,
      upgradeStubName: String = "Omarchy 27.2",
      spaceRequiredBytes: UInt64,
      macOSBytesBefore: UInt64,
      macOSBytesAfter: UInt64,
      plannedChanges: [OmarchyFirmwareUpgradeChange],
      untouchedGuarantees: [String],
      handoffInstructions: [String],
      summary: String
    ) {
      self.id = id
      self.action = action
      self.mode = mode
      self.isResume = isResume
      self.canUndo = canUndo
      self.waitingForRecovery = waitingForRecovery
      self.boardTarget = boardTarget
      self.chip = chip
      self.macOSVersion = macOSVersion
      self.currentOmarchyFirmware = currentOmarchyFirmware
      self.targetFirmware = targetFirmware
      self.macOSName = macOSName
      self.oldStubName = oldStubName
      self.upgradeStubName = upgradeStubName
      self.spaceRequiredBytes = spaceRequiredBytes
      self.macOSBytesBefore = macOSBytesBefore
      self.macOSBytesAfter = macOSBytesAfter
      self.plannedChanges = plannedChanges
      self.untouchedGuarantees = untouchedGuarantees
      self.handoffInstructions = handoffInstructions
      self.summary = summary
    }

    public init(from decoder: any Decoder) throws {
      let c = try decoder.container(keyedBy: CodingKeys.self)
      id = try c.decode(UUID.self, forKey: .id)
      action = try c.decode(OmarchyFirmwareUpgradeAction.self, forKey: .action)
      mode = try c.decode(FirmwareUpgradeMode.self, forKey: .mode)
      isResume = try c.decode(Bool.self, forKey: .isResume)
      canUndo = try c.decodeIfPresent(Bool.self, forKey: .canUndo) ?? false
      waitingForRecovery = try c.decodeIfPresent(Bool.self, forKey: .waitingForRecovery) ?? false
      boardTarget = try c.decode(String.self, forKey: .boardTarget)
      chip = try c.decode(String.self, forKey: .chip)
      macOSVersion = try c.decode(String.self, forKey: .macOSVersion)
      currentOmarchyFirmware = try c.decode(String.self, forKey: .currentOmarchyFirmware)
      targetFirmware = try c.decode(String.self, forKey: .targetFirmware)
      macOSName = try c.decode(String.self, forKey: .macOSName)
      oldStubName = try c.decode(String.self, forKey: .oldStubName)
      upgradeStubName = try c.decode(String.self, forKey: .upgradeStubName)
      spaceRequiredBytes = try c.decode(UInt64.self, forKey: .spaceRequiredBytes)
      macOSBytesBefore = try c.decode(UInt64.self, forKey: .macOSBytesBefore)
      macOSBytesAfter = try c.decode(UInt64.self, forKey: .macOSBytesAfter)
      plannedChanges = try c.decode([OmarchyFirmwareUpgradeChange].self, forKey: .plannedChanges)
      untouchedGuarantees = try c.decode([String].self, forKey: .untouchedGuarantees)
      handoffInstructions = try c.decode([String].self, forKey: .handoffInstructions)
      summary = try c.decode(String.self, forKey: .summary)
    }
  }

  /// Read-only structured progress snapshot sent over the existing
  /// `firmwareUpgradeProgress` XPC string channel. Carries ONLY real measured
  /// bytes (for downloads/copies) and real step counts — never invented estimates.
  public struct FirmwareUpgradeProgressSnapshot: Codable, Equatable, Sendable {
    public let isUndo: Bool
    public let stepIndex: Int
    public let totalSteps: Int
    public let phase: String
    public let bytesCompleted: UInt64?
    public let bytesTotal: UInt64?

    public init(
      isUndo: Bool,
      stepIndex: Int,
      totalSteps: Int,
      phase: String,
      bytesCompleted: UInt64? = nil,
      bytesTotal: UInt64? = nil
    ) {
      self.isUndo = isUndo
      self.stepIndex = stepIndex
      self.totalSteps = totalSteps
      self.phase = phase
      self.bytesCompleted = bytesCompleted
      self.bytesTotal = bytesTotal
    }

    public func encodedJSONString() -> String {
      guard let data = try? JSONEncoder().encode(self) else { return "" }
      return String(decoding: data, as: UTF8.self)
    }

    public static func decode(_ raw: String) -> FirmwareUpgradeProgressSnapshot? {
      let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
      guard trimmed.hasPrefix("{"), let data = trimmed.data(using: .utf8) else { return nil }
      return try? JSONDecoder().decode(FirmwareUpgradeProgressSnapshot.self, from: data)
    }
  }

  public struct OmarchyFirmwareUpgradeReply: Codable, Equatable, Sendable {
    public let ticket: OmarchyFirmwareUpgradeTicket?
    public let completed: Bool
    public let diskChanged: Bool
    public let safeToRetry: Bool
    public let canUndo: Bool
    public let message: String
    public let guidance: [String]
    public let handoffInstructions: [String]

    public init(
      ticket: OmarchyFirmwareUpgradeTicket? = nil,
      completed: Bool = false,
      diskChanged: Bool = false,
      safeToRetry: Bool = false,
      canUndo: Bool = false,
      message: String,
      guidance: [String] = [],
      handoffInstructions: [String] = []
    ) {
      self.ticket = ticket
      self.completed = completed
      self.diskChanged = diskChanged
      self.safeToRetry = safeToRetry
      self.canUndo = canUndo
      self.message = message
      self.guidance = guidance
      self.handoffInstructions = handoffInstructions
    }

    public init(from decoder: any Decoder) throws {
      let c = try decoder.container(keyedBy: CodingKeys.self)
      ticket = try c.decodeIfPresent(OmarchyFirmwareUpgradeTicket.self, forKey: .ticket)
      completed = try c.decode(Bool.self, forKey: .completed)
      diskChanged = try c.decode(Bool.self, forKey: .diskChanged)
      safeToRetry = try c.decode(Bool.self, forKey: .safeToRetry)
      canUndo = try c.decodeIfPresent(Bool.self, forKey: .canUndo) ?? false
      message = try c.decode(String.self, forKey: .message)
      guidance = try c.decode([String].self, forKey: .guidance)
      handoffInstructions = try c.decode([String].self, forKey: .handoffInstructions)
    }
  }

  public struct OmarchyFirmwareUpgradeFailure: LocalizedError, Equatable, Sendable {
    public let message: String
    public let diskChanged: Bool
    public let safeToRetry: Bool
    public let canUndo: Bool
    public let guidance: [String]

    public init(
      message: String,
      diskChanged: Bool = false,
      safeToRetry: Bool = false,
      canUndo: Bool = false,
      guidance: [String] = []
    ) {
      self.message = message
      self.diskChanged = diskChanged
      self.safeToRetry = safeToRetry
      self.canUndo = canUndo
      self.guidance = guidance
    }

    public var errorDescription: String? { message }
  }

  public enum FirmwareUpgradeDiagnostics {
    public static func explainResizeError(_ rawError: String) -> (cause: String, steps: [String]) {
      if rawError.contains("-69606") || rawError.contains("49187")
        || rawError.lowercased().contains("0xc023") || rawError.contains("error 35")
        || rawError.contains("APFS Container structures")
      {
        return (
          "macOS refused the APFS shrink (-69606) because live files or a local snapshot pinned blocks near the end of your macOS container while booted.",
          [
            "Restart macOS (clears live file locks and swap), then reopen Upgrade Firmware to continue safely.",
            "If -69606 repeats, check local snapshots in Terminal with: tmutil listlocalsnapshots / (remove old ones with sudo tmutil deletelocalsnapshots <date>), close heavy apps, wait a minute, and try again.",
            "If it still repeats, verify the macOS volume with Disk Utility First Aid (in macOS Recovery) before trying again.",
          ]
        )
      }
      if rawError.contains("-69519") || rawError.lowercased().contains("not enough")
        || rawError.lowercased().contains("minimum size")
      {
        return (
          "macOS reported not enough movable free space inside your macOS container (files or local snapshots pin the minimum size).",
          [
            "Free more space on macOS and check local snapshots with: tmutil listlocalsnapshots /.",
            "Restart macOS, then reopen Upgrade Firmware to continue safely.",
          ]
        )
      }
      return (
        "macOS could not shrink the APFS container.",
        [
          "Restart macOS, verify the macOS volume (diskutil verifyVolume /), and reopen Upgrade Firmware to continue safely.",
          "Check for local snapshots (tmutil listlocalsnapshots /) if the error repeats.",
        ]
      )
    }

    public static func parseDottedVersion(_ raw: String) -> (major: Int, minor: Int)? {
      let cleaned = raw.trimmingCharacters(in: .whitespacesAndNewlines)
      guard
        let match = try? NSRegularExpression(pattern: #"^([0-9]+)\.([0-9]+)"#)
          .firstMatch(in: cleaned, range: NSRange(cleaned.startIndex..., in: cleaned)),
        let majRange = Range(match.range(at: 1), in: cleaned),
        let minRange = Range(match.range(at: 2), in: cleaned),
        let major = Int(cleaned[majRange]),
        let minor = Int(cleaned[minRange])
      else { return nil }
      return (major, minor)
    }

    public static func isAtLeast272(_ version: String) -> Bool {
      guard let parsed = parseDottedVersion(version) else { return false }
      return parsed.major > 27 || (parsed.major == 27 && parsed.minor >= 2)
    }

    public static func parseStubInfoFirmwareVersion(_ data: Data) -> String? {
      guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
        let sysVer = obj["system_version"] as? [String: Any],
        let visible = sysVer["ProductUserVisibleVersion"] as? String
      else { return nil }
      let trimmed = visible.trimmingCharacters(in: .whitespacesAndNewlines)
      guard parseDottedVersion(trimmed) != nil else { return nil }
      return trimmed
    }
  }

  /// Read-only host facts gathered before planning.
  struct FirmwareUpgradeHostFacts: Equatable, Sendable {
    let chip: String
    let boardTarget: String
    let macOSVersion: String
    let macOSVGID: String
    let ownerUsername: String
    let ownerPlistsPresent: Bool
    let macOSCurrentBytes: UInt64
    let macOSMaximumBytes: UInt64
    let macOSMinimumNoGuardBytes: UInt64
    let macOSMinimumPreferredBytes: UInt64?
    let macOSPartitionBytes: UInt64
  }

  struct FirmwareUpgradeDiskState: Codable, Equatable, Sendable {
    let macOSCurrentBytes: UInt64
    let macOSMaximumBytes: UInt64
    let macOSPartitionBytes: UInt64
    let partitionUUIDs: [String]
  }

  struct CreatedUpgradeStub: Equatable, Sendable {
    let sliceIdentifier: String
    let partUUID: String
    let containerReference: String
    let containerUUID: String
    let dataVolumeIdentifier: String
  }

  struct PopulatedUpgradeStub: Equatable, Sendable {
    let stubVGID: String
    let stubSystemUUID: String
    let stubPrebootUUID: String
  }

  /// Exact live state of a journal-recorded `Omarchy 27.2` APFS container
  /// inspected whether its System volume is mounted or unmounted.
  enum UpgradeStubContainerState: Codable, Equatable, Sendable {
    /// Bare 1-volume APFS container with no roles (ready for `AppleStubBuilder.buildStub`).
    case bare
    /// Partly built container (roles created mid-`AppleStubBuilder` without complete staging).
    /// Must be removed with Undo Upgrade before retrying.
    case partial(detail: String)
    /// Complete 4-role container with `upgrade-config.json` staged, not yet armed (`SystemVersion.plist` visible).
    case populatedUnarmed(vgid: String, systemUUID: String, prebootUUID: String)
    /// Complete 4-role container with `.IAPhysicalMedia` active + `SystemVersion-disabled.plist` (waiting for Recovery).
    case populatedArmed(vgid: String, systemUUID: String, prebootUUID: String)
    /// Complete 4-role container where Recovery enrollment already finished (`installation.json` present, `.IAPhysicalMedia` gone).
    case enrolled(vgid: String, systemUUID: String, prebootUUID: String)
  }

  /// Privileged macOS operations for the 27.2 upgrade (`Installer → Recovery → Done!`).
  /// Intentionally has NO `deleteContainer` or `erasePartition` method: the
  /// upgrade flow NEVER automatically deletes partitions on failure.
  protocol FirmwareUpgradeOperating: Sendable {
    func hasActiveResizeProcess() -> Bool
    func hostFacts() throws -> FirmwareUpgradeHostFacts
    func snapshot() throws -> RemovalSnapshot
    func readDiskState(macOSPartUUID: String, disk: String) throws -> FirmwareUpgradeDiskState
    func evidence(for installation: RemovalInstallation, disk: String) throws -> RemovalEvidence
    func readOldFirmwareVersion(for installation: RemovalInstallation, disk: String) throws
      -> String?
    func readESP1Readiness(
      for installation: RemovalInstallation,
      disk: String
    ) throws -> FirmwareUpgradeReadinessFiles?
    /// Verifies Recovery template (`codesign` + `RecoveryBundleInventory` + `OmarchyRecoveryBootModes`),
    /// pinned 27.2 (`26B123`) IPSW reachability & `Content-Length`, and staging free space BEFORE
    /// any disk mutation occurs.
    func verifyPreflightAssets(
      bootMode: RecoveryBootMode,
      stagingRequiredBytes: UInt64
    ) throws
    func readCurrentDefaultBootGroupUUID() throws -> String?
    func loadJournal() throws -> FirmwareUpgradeJournal?
    func saveJournal(_ journal: FirmwareUpgradeJournal) throws
    /// Inspects a journal-recorded `Omarchy 27.2` container whether mounted or unmounted.
    func inspectUpgradeStub(
      stubPartUUID: String, containerUUID: String, stubName: String, disk: String
    ) throws -> UpgradeStubContainerState
    func shrinkMacOS(macOSPartUUID: String, toBytes: UInt64, disk: String) throws
    func addUpgradeAPFSStub(
      macOSPartUUID: String,
      stubName: String,
      beforePartitionUUIDs: Set<String>,
      beforeContainerUUIDs: Set<String>,
      disk: String
    ) throws -> CreatedUpgradeStub
    func populateStubAndRecovery(
      journal: FirmwareUpgradeJournal,
      readiness: FirmwareUpgradeReadiness,
      espFiles: FirmwareUpgradeReadinessFiles,
      authorization: MachineOwnerAuthorization?,
      disk: String
    ) async throws -> PopulatedUpgradeStub
    func populateStubAndRecovery(
      journal: FirmwareUpgradeJournal,
      readiness: FirmwareUpgradeReadiness,
      espFiles: FirmwareUpgradeReadinessFiles,
      authorization: MachineOwnerAuthorization?,
      disk: String,
      progress: @escaping @Sendable (FirmwareUpgradeProgressSnapshot) -> Void
    ) async throws -> PopulatedUpgradeStub
    func armUpgradeForRecovery(
      journal: FirmwareUpgradeJournal,
      authorization: MachineOwnerAuthorization?,
      disk: String
    ) throws
    /// Restores the recorded prior default startup disk alone (without re-running
    /// Step 3a `blessAndPrepareForStep2`) when a previous run stopped with
    /// `needsDefaultRestore == true`.
    func restorePreviousDefaultBoot(
      journal: FirmwareUpgradeJournal,
      authorization: MachineOwnerAuthorization?,
      disk: String
    ) throws
    func applyPostRecoveryLogoAndBootable(
      journal: FirmwareUpgradeJournal,
      disk: String
    ) throws
    /// Deletes only the journal-proven `Omarchy 27.2` APFS container after
    /// verifying UUIDs on live `disk`, confirming it is not enrolled or the
    /// only Omarchy startup area. Never touches `oldStub`, `ESP1`, or Linux.
    func deleteUpgradeStubContainer(
      stubPartUUID: String,
      stubContainerUUID: String,
      macOSStoreUUID: String,
      macOSContainerUUID: String,
      oldStubPartUUID: String,
      oldStubContainerUUID: String,
      stubName: String,
      disk: String
    ) throws
    /// Re-verifies `absentStubPartUUID` is gone and `macOSPartUUID` matches
    /// `macOSContainerUUID` live, then grows macOS back to reclaim the space.
    func growMacOSAfterUndo(
      macOSPartUUID: String,
      macOSContainerUUID: String,
      absentStubPartUUID: String?,
      disk: String
    ) throws
    /// Atomically retires `firmware-upgrade-272.json` after Undo finishes.
    func retireJournal(reason: String) throws
  }

  extension FirmwareUpgradeOperating {
    func populateStubAndRecovery(
      journal: FirmwareUpgradeJournal,
      readiness: FirmwareUpgradeReadiness,
      espFiles: FirmwareUpgradeReadinessFiles,
      authorization: MachineOwnerAuthorization?,
      disk: String,
      progress: @escaping @Sendable (FirmwareUpgradeProgressSnapshot) -> Void
    ) async throws -> PopulatedUpgradeStub {
      try await populateStubAndRecovery(
        journal: journal,
        readiness: readiness,
        espFiles: espFiles,
        authorization: authorization,
        disk: disk
      )
    }
  }

  /// Validated, immutable macOS upgrade plan built strictly read-only.
  struct OmarchyFirmwareUpgradePlan: Codable, Equatable, Sendable {
    static let stubBytes: UInt64 = 6_000_000_000
    static let maxUndoableStubBytes: UInt64 = 8_500_000_000
    static let macOSHeadroomBytes: UInt64 = 38_000_000_000
    /// Same conservative 11 GiB staging space rule as fresh 27.2 installs
    /// (`NativeStubStagingRequirement.conservative(forStubVersion: "27.2")`).
    static let stagingRequiredBytes: UInt64 =
      NativeStubStagingRequirement.conservative(forStubVersion: "27.2").requiredFreeBytes
    static let defaultStubName = "Omarchy 27.2"
    static let alignmentToleranceBytes: UInt64 = 16 << 20

    let action: OmarchyFirmwareUpgradeAction
    let chip: FirmwareUpgradeChip
    let mode: FirmwareUpgradeMode
    let boardTarget: String
    let macOSVersion: String
    let ownerUsername: String
    let currentOmarchyFirmware: String
    let snapshot: RemovalSnapshot
    let macOS: RemovalPartition
    let macOSVGID: String
    let macOSName: String
    let original: RemovalInstallation
    let originalStubContainerUUID: String
    let originalEvidence: RemovalEvidence
    let readiness: FirmwareUpgradeReadiness?
    let readinessFiles: FirmwareUpgradeReadinessFiles?
    let existingJournal: FirmwareUpgradeJournal?
    let observedStubState: UpgradeStubContainerState?
    let undoNeedsDefaultRestore: Bool
    let undoStubPresent: Bool
    let undoReclaimBytes: UInt64
    let waitingForRecovery: Bool
    let spaceRequiredBytes: UInt64
    let macOSBytesBefore: UInt64
    let macOSBytesAfter: UInt64
    let baselineDiskState: FirmwareUpgradeDiskState

    init(
      disks: any FirmwareUpgradeOperating,
      action: OmarchyFirmwareUpgradeAction = .prepare,
      approvedBoards: [String: FirmwareUpgradeChip] = FirmwareUpgradeBoardPolicy.approvedBoardChips
    ) throws {
      guard !disks.hasActiveResizeProcess() else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "A macOS APFS disk resize is currently running. Wait for it to finish, then reopen Upgrade Firmware. Nothing was changed.",
          safeToRetry: true
        )
      }

      let facts = try disks.hostFacts()
      let validatedChip = try FirmwareUpgradeBoardPolicy.validate(
        chip: facts.chip, boardTarget: facts.boardTarget, approvedBoards: approvedBoards)

      guard FirmwareUpgradeDiagnostics.isAtLeast272(facts.macOSVersion) else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "macOS is version \(facts.macOSVersion). Update macOS to 27.2 or later first, then reopen Upgrade Firmware. Nothing was changed."
        )
      }
      guard facts.ownerPlistsPresent else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "macOS owner security files are missing in Preboot for this volume group (required in Recovery). Restart macOS and sign in with your owner account before trying again. Nothing was changed."
        )
      }

      let liveSnapshot = try disks.snapshot()
      let sorted = liveSnapshot.partitions.sorted { $0.offset < $1.offset }
      guard sorted.count >= 3,
        sorted[0].type == "Apple_APFS_ISC",
        sorted[sorted.count - 1].type == "Apple_APFS_Recovery",
        sorted[1].type == "Apple_APFS",
        sorted[1].uuid == liveSnapshot.macOSStoreUUID
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "The internal disk does not have the expected Apple Silicon layout. Nothing was changed."
        )
      }
      let liveMacOS = sorted[1]
      let macOSName =
        liveSnapshot.containers.first { $0.uuid == liveSnapshot.macOSContainerUUID }?.volumes
        .first { $0.roles == ["System"] }?.name ?? "Macintosh HD"

      // Never proceed if macOS APFS container is trapped (CurrentSize < TotalSize).
      guard facts.macOSCurrentBytes <= facts.macOSPartitionBytes,
        facts.macOSPartitionBytes - facts.macOSCurrentBytes <= Self.alignmentToleranceBytes
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Your macOS APFS container is smaller than its partition (trapped space from an earlier interrupted resize). Restart macOS and verify the macOS disk before retrying. Do not use Installation → Remove Omarchy… unless you want to delete all of Omarchy and its files. Nothing was changed.",
          guidance: [
            "Restart macOS so storagekitd clears its state, then check the macOS disk with Disk Utility First Aid.",
            "Note: Installation → Remove Omarchy… deletes all of Omarchy and its files, not only trapped space.",
          ]
        )
      }

      let mode: FirmwareUpgradeMode = .sharedESP
      var journal = try disks.loadJournal()

      if action == .undo {
        guard let existing = journal, existing.phase != .notStarted else {
          throw OmarchyFirmwareUpgradeFailure(
            message:
              "No unfinished 27.2 upgrade record was found to undo. Nothing was changed."
          )
        }
        guard existing.phase != .postRecoveryComplete else {
          throw OmarchyFirmwareUpgradeFailure(
            message:
              "“\(existing.upgradeStubName)” was already approved in Recovery. Undo Upgrade refuses to remove an approved 27.2 startup area. Nothing was changed."
          )
        }
      }

      if let existing = journal {
        guard existing.schema == 1,
          existing.mode == mode,
          existing.macOSStoreUUID == liveSnapshot.macOSStoreUUID,
          existing.macOSContainerUUID == liveSnapshot.macOSContainerUUID,
          existing.macOSVGID == facts.macOSVGID
        else {
          throw OmarchyFirmwareUpgradeFailure(
            message:
              "A saved firmware-upgrade record doesn’t match this Mac’s current disk. Inspect the disk layout before changing anything. Nothing was changed."
          )
        }
        if let stubPartUUID = existing.stubPartUUID,
          stubPartUUID == liveSnapshot.macOSStoreUUID
            || stubPartUUID == existing.oldStubPartUUID
            || stubPartUUID == existing.oldESPUUID
            || existing.linuxPartUUIDs.contains(stubPartUUID)
        {
          throw OmarchyFirmwareUpgradeFailure(
            message:
              "Refusing: the saved upgrade record points at a protected system or Omarchy partition (\(stubPartUUID)). Nothing was changed."
          )
        }
        if let stubContainerUUID = existing.stubContainerUUID,
          stubContainerUUID == liveSnapshot.macOSContainerUUID
            || stubContainerUUID == existing.oldStubContainerUUID
        {
          throw OmarchyFirmwareUpgradeFailure(
            message:
              "Refusing: the saved upgrade record points at the running macOS or original Omarchy APFS container. Nothing was changed."
          )
        }
        if let stubVGID = existing.stubVGID, !stubVGID.isEmpty,
          stubVGID == facts.macOSVGID || stubVGID == existing.oldStubVGID
        {
          throw OmarchyFirmwareUpgradeFailure(
            message:
              "Refusing: “\(existing.upgradeStubName)” matches the running system or original Omarchy volume group. Nothing was changed."
          )
        }
        if let priorDefault = existing.priorDefaultGroupUUID, !priorDefault.isEmpty {
          guard
            priorDefault == existing.oldStubVGID || priorDefault == existing.macOSVGID,
            priorDefault != existing.stubVGID
          else {
            throw OmarchyFirmwareUpgradeFailure(
              message:
                "Refusing: the saved previous startup disk (\(priorDefault)) is neither your original Omarchy nor macOS. Nothing was changed."
            )
          }
        }
      }

      if action == .undo, let existing = journal {
        let oldPresent =
          liveSnapshot.partitions.contains(where: {
            $0.uuid == existing.oldStubPartUUID && $0.type == "Apple_APFS"
          })
          && liveSnapshot.containers.contains(where: {
            $0.storeUUID == existing.oldStubPartUUID && $0.uuid == existing.oldStubContainerUUID
          })
        guard oldPresent else {
          throw OmarchyFirmwareUpgradeFailure(
            message:
              "Refusing to undo: your original “\(existing.oldStubName)” startup area is no longer on disk, so “\(existing.upgradeStubName)” is the only Omarchy startup area left. Nothing was changed."
          )
        }
      }

      // Project out any already-created upgrade stub named by the journal so we
      // re-verify the untouched original Omarchy installation with RemovalLayout.
      let journalUpgradeUUIDs = Set([journal?.stubPartUUID].compactMap { $0 })
      let projectedSnapshot = RemovalSnapshot(
        disk: liveSnapshot.disk,
        devicePath: liveSnapshot.devicePath,
        diskSize: liveSnapshot.diskSize,
        macOSStoreUUID: liveSnapshot.macOSStoreUUID,
        macOSContainerUUID: liveSnapshot.macOSContainerUUID,
        partitions: liveSnapshot.partitions.filter { !journalUpgradeUUIDs.contains($0.uuid) },
        containers: liveSnapshot.containers.filter { !journalUpgradeUUIDs.contains($0.storeUUID) },
        macOSContainerCeiling: liveSnapshot.macOSContainerCeiling,
        macOSContainerFree: liveSnapshot.macOSContainerFree
      )
      let layout: RemovalLayout
      do {
        layout = try RemovalLayout.recognize(projectedSnapshot)
      } catch {
        let detail = (error as? RemovalFailure)?.message ?? error.localizedDescription
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Could not verify a single existing Omarchy installation (if an un-journaled “\(Self.defaultStubName)” or script partition is on disk, remove that partition manually; note that Installation → Remove Omarchy… deletes all of Omarchy and its files): \(detail)"
        )
      }
      guard case .installation(let foundOriginal, _, _, _) = layout else {
        if action == .undo, let existing = journal {
          throw OmarchyFirmwareUpgradeFailure(
            message:
              "Refusing to undo: your original “\(existing.oldStubName)” startup area is not intact on disk, so “\(existing.upgradeStubName)” cannot be safely removed. Nothing was changed."
          )
        }
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "No existing Omarchy installation was found to upgrade. Nothing was changed."
        )
      }

      let origEvidence: RemovalEvidence
      do {
        origEvidence = try disks.evidence(for: foundOriginal, disk: liveSnapshot.disk)
      } catch {
        let detail = (error as? RemovalFailure)?.message ?? error.localizedDescription
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Could not read the existing Omarchy installation’s records: \(detail) Nothing was changed."
        )
      }
      if let problem = origEvidence.problem(for: foundOriginal) {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Found “\(foundOriginal.name)”, but \(problem). Nothing was changed."
        )
      }
      guard
        let origStubContainer = liveSnapshot.containers.first(where: {
          $0.storeUUID == foundOriginal.stub.uuid
        })
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Could not resolve the existing Omarchy APFS container UUID. Nothing was changed."
        )
      }

      if let existing = journal {
        guard existing.oldStubPartUUID == foundOriginal.stub.uuid,
          existing.oldStubContainerUUID == origStubContainer.uuid,
          existing.oldStubVGID == foundOriginal.system.group,
          existing.oldESPUUID == foundOriginal.esp.uuid
        else {
          throw OmarchyFirmwareUpgradeFailure(
            message:
              "The saved firmware-upgrade record names a different Omarchy installation than the one on disk. Nothing was changed."
          )
        }
      }

      guard
        let oldFW = try disks.readOldFirmwareVersion(for: foundOriginal, disk: liveSnapshot.disk),
        FirmwareUpgradeDiagnostics.parseDottedVersion(oldFW) != nil
      else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Could not verify the current firmware version of “\(foundOriginal.name)”. Nothing was changed."
        )
      }
      if FirmwareUpgradeDiagnostics.isAtLeast272(oldFW) {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "“\(foundOriginal.name)” is already on firmware \(oldFW) (27.2 or newer). No firmware upgrade is needed. Nothing was changed."
        )
      }

      var neededBytes: UInt64 = 0
      var verifiedReadiness: FirmwareUpgradeReadiness?
      var verifiedReadinessFiles: FirmwareUpgradeReadinessFiles?
      var stubState: UpgradeStubContainerState?
      var undoNeedsDefaultRestore = false
      var undoStubPresent = false
      var undoReclaimBytes: UInt64 = 0

      switch action {
      case .restoreDefault:
        guard let existing = journal, existing.phase != .notStarted else {
          throw OmarchyFirmwareUpgradeFailure(
            message:
              "No 27.2 upgrade record was found to restore the previous startup disk. Nothing was changed."
          )
        }
        guard existing.phase != .postRecoveryComplete else {
          throw OmarchyFirmwareUpgradeFailure(
            message:
              "“\(existing.upgradeStubName)” was already approved in Recovery. Nothing was changed."
          )
        }
        undoNeedsDefaultRestore = true
        neededBytes = 0

      case .undo:
        guard let existing = journal, existing.phase != .notStarted else {
          throw OmarchyFirmwareUpgradeFailure(
            message: "No unfinished 27.2 upgrade record was found to undo. Nothing was changed."
          )
        }
        let freeAfterMacOS =
          facts.macOSMaximumBytes > facts.macOSCurrentBytes
          ? facts.macOSMaximumBytes - facts.macOSCurrentBytes : 0
        var detectedStubVGID = existing.stubVGID

        if let stubPartUUID = existing.stubPartUUID {
          if let stubPart = liveSnapshot.partitions.first(where: { $0.uuid == stubPartUUID }) {
            guard let stubContainerUUID = existing.stubContainerUUID else {
              throw OmarchyFirmwareUpgradeFailure(
                message:
                  "The saved upgrade record is missing the container UUID for “\(existing.upgradeStubName)”. Nothing was changed."
              )
            }
            guard stubPart.type == "Apple_APFS",
              stubPart.size <= Self.maxUndoableStubBytes,
              sorted.count >= 3,
              sorted[2].uuid == stubPartUUID
            else {
              throw OmarchyFirmwareUpgradeFailure(
                message:
                  "“\(existing.upgradeStubName)” (\(stubPartUUID)) no longer matches the expected 27.2 partition layout right after macOS. Nothing was changed."
              )
            }
            guard
              let liveStubContainer = liveSnapshot.containers.first(where: {
                $0.storeUUID == stubPartUUID && $0.uuid == stubContainerUUID
              })
            else {
              throw OmarchyFirmwareUpgradeFailure(
                message:
                  "The live APFS container on “\(existing.upgradeStubName)” (\(stubPartUUID)) does not match the saved upgrade record (\(stubContainerUUID)). Nothing was changed."
              )
            }
            guard
              !liveStubContainer.volumes.contains(where: {
                $0.group == facts.macOSVGID || $0.group == foundOriginal.system.group
              })
            else {
              throw OmarchyFirmwareUpgradeFailure(
                message:
                  "Refusing to undo: “\(existing.upgradeStubName)” shares a volume group with macOS or “\(foundOriginal.name)”. Nothing was changed."
              )
            }
            let inspected = try disks.inspectUpgradeStub(
              stubPartUUID: stubPartUUID,
              containerUUID: stubContainerUUID,
              stubName: existing.upgradeStubName,
              disk: liveSnapshot.disk
            )
            stubState = inspected
            switch inspected {
            case .enrolled:
              throw OmarchyFirmwareUpgradeFailure(
                message:
                  "“\(existing.upgradeStubName)” has already been approved by Recovery. Undo Upgrade refuses to delete an approved 27.2 startup area. Nothing was changed."
              )
            case .populatedUnarmed(let vgid, _, _), .populatedArmed(let vgid, _, _):
              guard vgid != facts.macOSVGID, vgid != foundOriginal.system.group else {
                throw OmarchyFirmwareUpgradeFailure(
                  message:
                    "Refusing to undo: “\(existing.upgradeStubName)” matches the running system or original Omarchy volume group. Nothing was changed."
                )
              }
              detectedStubVGID = vgid
            case .bare, .partial:
              break
            }
            undoStubPresent = true
            undoReclaimBytes = stubPart.size + freeAfterMacOS
          } else {
            // Stub partition already deleted in an earlier interrupted Undo run;
            // confirm its container is also gone so we only grow macOS back and retire the journal.
            if let stubContainerUUID = existing.stubContainerUUID,
              liveSnapshot.containers.contains(where: { $0.uuid == stubContainerUUID })
            {
              throw OmarchyFirmwareUpgradeFailure(
                message:
                  "The saved 27.2 container (\(stubContainerUUID)) still appears on another partition. Inspect the disk layout before changing anything. Nothing was changed."
              )
            }
            undoStubPresent = false
            undoReclaimBytes = freeAfterMacOS
          }
        } else {
          // Phase `.macOSShrunkForStub` (no stub partition created yet; grow macOS back + retire journal).
          undoStubPresent = false
          undoReclaimBytes = freeAfterMacOS
        }

        let mustCheckDefault =
          undoStubPresent
          && (detectedStubVGID != nil || existing.stubPopulated || existing.recoveryArmed
            || existing.needsDefaultRestore)
        if mustCheckDefault {
          let currentDefault: String?
          do {
            currentDefault = try disks.readCurrentDefaultBootGroupUUID()
          } catch {
            throw OmarchyFirmwareUpgradeFailure(
              message:
                "Could not verify the current default startup disk before removing “\(existing.upgradeStubName)” (\(error.localizedDescription)). Stopping safely before deleting anything. Nothing was changed.",
              safeToRetry: true
            )
          }
          guard let currentDefault, !currentDefault.isEmpty else {
            throw OmarchyFirmwareUpgradeFailure(
              message:
                "Could not read the current default startup disk before removing “\(existing.upgradeStubName)”. Stopping safely before deleting anything. Nothing was changed.",
              safeToRetry: true
            )
          }
          if existing.needsDefaultRestore
            || (detectedStubVGID != nil && !detectedStubVGID!.isEmpty
              && currentDefault == detectedStubVGID)
          {
            undoNeedsDefaultRestore = true
          }
        } else if existing.needsDefaultRestore {
          undoNeedsDefaultRestore = true
        }
        neededBytes = 0

      case .postRecovery:
        guard let existing = journal,
          let stubPartUUID = existing.stubPartUUID,
          let stubContainerUUID = existing.stubContainerUUID,
          let stubVGID = existing.stubVGID,
          existing.phase == .stubPopulated || existing.phase == .recoveryArmed
            || existing.phase == .postRecoveryComplete
        else {
          throw OmarchyFirmwareUpgradeFailure(
            message:
              "No prepared 27.2 startup area was found to finish post-recovery setup. Run Prepare Upgrade first. Nothing was changed."
          )
        }
        guard liveSnapshot.partitions.contains(where: { $0.uuid == stubPartUUID }),
          liveSnapshot.containers.contains(where: {
            $0.storeUUID == stubPartUUID && $0.uuid == stubContainerUUID
          }),
          !stubVGID.isEmpty
        else {
          throw OmarchyFirmwareUpgradeFailure(
            message:
              "The recorded 27.2 startup area (\(stubPartUUID)) is missing or changed on disk. Nothing was changed."
          )
        }
        neededBytes = 0

      case .prepare:
        // Inspect any existing journal-recorded 27.2 container (mounted or unmounted) FIRST
        // so we can give clear guidance on interrupted Undo, partial, or already-enrolled runs.
        if let existing = journal,
          let stubPartUUID = existing.stubPartUUID,
          let stubContainerUUID = existing.stubContainerUUID
        {
          // If an earlier Undo already deleted the 27.2 partition before growing
          // macOS or retiring the journal, direct the user back to Undo Upgrade.
          guard liveSnapshot.partitions.contains(where: { $0.uuid == stubPartUUID }) else {
            if liveSnapshot.containers.contains(where: { $0.uuid == stubContainerUUID }) {
              throw OmarchyFirmwareUpgradeFailure(
                message:
                  "The saved 27.2 container (\(stubContainerUUID)) still appears on another partition. Inspect the disk layout before changing anything. Nothing was changed."
              )
            }
            throw OmarchyFirmwareUpgradeFailure(
              message:
                "“\(existing.upgradeStubName)” was already removed during an earlier Undo, but macOS has not reclaimed the freed space or retired the upgrade record yet. Click Undo Upgrade to finish returning the space to macOS (your existing “\(foundOriginal.name)”, shared EFI, and Linux files were not touched). Nothing was changed.",
              safeToRetry: true,
              canUndo: true,
              guidance: [
                "Click Undo Upgrade below to finish returning freed space to macOS and retire the upgrade record.",
                "Do not use Installation → Remove Omarchy… unless you want to delete all of Omarchy and its files.",
              ]
            )
          }
          let inspected = try disks.inspectUpgradeStub(
            stubPartUUID: stubPartUUID,
            containerUUID: stubContainerUUID,
            stubName: existing.upgradeStubName,
            disk: liveSnapshot.disk
          )
          stubState = inspected
          switch inspected {
          case .partial(let detail):
            throw OmarchyFirmwareUpgradeFailure(
              message:
                "“\(existing.upgradeStubName)” (\(stubPartUUID)) was partly built during an earlier interrupted run (\(detail)) and cannot be overwritten in place. Click Undo Upgrade to remove only “\(existing.upgradeStubName)” and return its space to macOS (your existing “\(foundOriginal.name)”, shared EFI, and Linux files will not be touched), then run Upgrade Firmware again. Nothing was changed.",
              safeToRetry: true,
              canUndo: true,
              guidance: [
                "Click Undo Upgrade below to remove only the partial “\(existing.upgradeStubName)” area (\(stubPartUUID)) and return its space to macOS.",
                "Your existing “\(foundOriginal.name)”, shared EFI partition, and Linux files stay untouched.",
                "Do not use Installation → Remove Omarchy… unless you want to delete all of Omarchy and its files.",
              ]
            )
          case .bare:
            if existing.phase == .stubPopulated || existing.phase == .recoveryArmed {
              throw OmarchyFirmwareUpgradeFailure(
                message:
                  "Recorded startup area “\(existing.upgradeStubName)” (\(stubPartUUID)) is unexpectedly empty. Click Undo Upgrade to remove only “\(existing.upgradeStubName)” and return its space to macOS before retrying. Nothing was changed.",
                safeToRetry: true,
                canUndo: true
              )
            }
          case .populatedUnarmed(let vgid, let sysUUID, let prebootUUID):
            // If a previous run finished AppleStubBuilder right before saving the journal,
            // advance the in-memory journal cleanly to `.stubPopulated` so we resume at arming!
            if existing.phase == .stubCreated {
              var advanced = existing
              advanced.stubVGID = vgid
              advanced.stubSystemUUID = sysUUID
              advanced.stubPrebootUUID = prebootUUID
              advanced.stubPopulated = true
              advanced.phase = .stubPopulated
              journal = advanced
            }
          case .populatedArmed(let vgid, let sysUUID, let prebootUUID):
            if existing.phase == .stubCreated || existing.phase == .stubPopulated {
              var advanced = existing
              advanced.stubVGID = vgid
              advanced.stubSystemUUID = sysUUID
              advanced.stubPrebootUUID = prebootUUID
              advanced.stubPopulated = true
              advanced.recoveryArmed = true
              advanced.phase = .recoveryArmed
              journal = advanced
            }
          case .enrolled(let vgid, let sysUUID, let prebootUUID):
            var advanced = existing
            advanced.stubVGID = vgid
            advanced.stubSystemUUID = sysUUID
            advanced.stubPrebootUUID = prebootUUID
            advanced.stubPopulated = true
            advanced.recoveryArmed = true
            advanced.phase = .postRecoveryComplete
            journal = advanced
          }
        }

        let effectivePhase = journal?.phase ?? .notStarted
        let undoAvailableOnError =
          journal != nil && effectivePhase != .notStarted && effectivePhase != .postRecoveryComplete
        let needsBuildOrStage =
          effectivePhase == .notStarted || effectivePhase == .macOSShrunkForStub
          || effectivePhase == .stubCreated

        // Verify ESP1 readiness manifest + Stage 1 Mach-O + Stage 2 + UKI + real BLAKE2b-512
        // + all 3 required vendorfw files BEFORE touching any partition or re-arming Recovery.
        if effectivePhase != .postRecoveryComplete {
          guard
            let espFiles = try disks.readESP1Readiness(
              for: foundOriginal, disk: liveSnapshot.disk)
          else {
            throw OmarchyFirmwareUpgradeFailure(
              message:
                "Omarchy has not finished updating for 27.2 yet (missing omarchy/upgrade-272-ready.json on the EFI partition). Update Omarchy first, restart once, and then reopen Upgrade Firmware in macOS. Nothing was changed.",
              safeToRetry: true,
              canUndo: undoAvailableOnError
            )
          }
          do {
            verifiedReadiness = try FirmwareUpgradeReadinessVerifier.verify(
              espFiles, chip: validatedChip, espUUID: foundOriginal.esp.uuid)
            verifiedReadinessFiles = espFiles
          } catch let failure as OmarchyFirmwareUpgradeFailure {
            throw OmarchyFirmwareUpgradeFailure(
              message: failure.message,
              diskChanged: failure.diskChanged,
              safeToRetry: failure.safeToRetry,
              canUndo: undoAvailableOnError,
              guidance: failure.guidance
            )
          }
        }

        // Preflight Recovery template, 27.2 IPSW download reachability/size, and staging space
        // BEFORE the first disk change (zero env vars in the real path).
        if needsBuildOrStage {
          do {
            try disks.verifyPreflightAssets(
              bootMode: validatedChip.expectedRecoveryBootMode,
              stagingRequiredBytes: Self.stagingRequiredBytes
            )
          } catch let failure as OmarchyFirmwareUpgradeFailure {
            throw OmarchyFirmwareUpgradeFailure(
              message: failure.message,
              diskChanged: failure.diskChanged,
              safeToRetry: failure.safeToRetry,
              canUndo: undoAvailableOnError,
              guidance: failure.guidance
            )
          }
        }

        // Compute remaining shrink bytes without ever double-shrinking.
        if let existing = journal {
          switch existing.phase {
          case .notStarted:
            neededBytes = Self.stubBytes
          case .macOSShrunkForStub:
            let freeAfterMacOS =
              facts.macOSMaximumBytes > facts.macOSCurrentBytes
              ? facts.macOSMaximumBytes - facts.macOSCurrentBytes : 0
            guard freeAfterMacOS + Self.alignmentToleranceBytes >= Self.stubBytes else {
              throw OmarchyFirmwareUpgradeFailure(
                message:
                  "The saved upgrade record expects \(RemovalText.size(Self.stubBytes)) of free space after macOS from an earlier shrink, but only \(RemovalText.size(freeAfterMacOS)) is available. Click Undo Upgrade to reclaim remaining free space and retire the record, or inspect the disk layout before continuing. Nothing was changed.",
                safeToRetry: true,
                canUndo: true
              )
            }
            neededBytes = 0
          case .stubCreated, .stubPopulated, .recoveryArmed, .postRecoveryComplete:
            neededBytes = 0
          }
        } else {
          if facts.macOSMaximumBytes > facts.macOSCurrentBytes,
            facts.macOSMaximumBytes - facts.macOSCurrentBytes > Self.alignmentToleranceBytes
          {
            let gap = facts.macOSMaximumBytes - facts.macOSCurrentBytes
            throw OmarchyFirmwareUpgradeFailure(
              message:
                "\(RemovalText.size(gap)) of unallocated free space already sits directly after macOS. Reclaim or inspect it first so Upgrade Firmware does not shrink macOS twice (note: Installation → Remove Omarchy… deletes all of Omarchy and its files). Nothing was changed."
            )
          }
          neededBytes = Self.stubBytes
        }

        if neededBytes > 0 {
          guard facts.macOSCurrentBytes > neededBytes else {
            throw OmarchyFirmwareUpgradeFailure(
              message:
                "Not enough space on macOS to carve \(RemovalText.size(neededBytes)) for the 27.2 startup area. Nothing was changed."
            )
          }
          let afterAll = facts.macOSCurrentBytes - neededBytes
          var requiredMinimum = facts.macOSMinimumNoGuardBytes + Self.macOSHeadroomBytes
          if let pref = facts.macOSMinimumPreferredBytes, pref > requiredMinimum {
            requiredMinimum = pref
          }
          guard afterAll >= requiredMinimum else {
            throw OmarchyFirmwareUpgradeFailure(
              message:
                "Not enough movable free space on macOS to carve \(RemovalText.size(neededBytes)) while keeping safe macOS headroom (current \(RemovalText.size(facts.macOSCurrentBytes)), target \(RemovalText.size(afterAll)), required minimum \(RemovalText.size(requiredMinimum))). Free space or clear local snapshots (`tmutil listlocalsnapshots /`) and try again. Nothing was changed."
            )
          }
        }
      }

      self.action = action
      self.chip = validatedChip
      self.mode = mode
      self.boardTarget = facts.boardTarget
      self.macOSVersion = facts.macOSVersion
      self.ownerUsername = facts.ownerUsername
      self.currentOmarchyFirmware = oldFW
      self.snapshot = liveSnapshot
      self.macOS = liveMacOS
      self.macOSVGID = facts.macOSVGID
      self.macOSName = macOSName
      self.original = foundOriginal
      self.originalStubContainerUUID = origStubContainer.uuid
      self.originalEvidence = origEvidence
      self.readiness = verifiedReadiness
      self.readinessFiles = verifiedReadinessFiles
      self.existingJournal = journal
      self.observedStubState = stubState
      self.undoNeedsDefaultRestore = undoNeedsDefaultRestore
      self.undoStubPresent = undoStubPresent
      self.undoReclaimBytes = undoReclaimBytes
      let currentDefaultBoot = try? disks.readCurrentDefaultBootGroupUUID()
      if action == .prepare, let existing = journal, existing.phase == .recoveryArmed {
        if let stubVGID = existing.stubVGID, !stubVGID.isEmpty,
          let currentDefaultBoot, !currentDefaultBoot.isEmpty
        {
          self.waitingForRecovery = (currentDefaultBoot == stubVGID)
        } else {
          self.waitingForRecovery = existing.needsDefaultRestore
        }
      } else {
        self.waitingForRecovery = false
      }
      self.spaceRequiredBytes = neededBytes
      self.macOSBytesBefore = facts.macOSCurrentBytes
      self.macOSBytesAfter =
        action == .undo
        ? facts.macOSCurrentBytes + undoReclaimBytes
        : (facts.macOSCurrentBytes >= neededBytes ? facts.macOSCurrentBytes - neededBytes : 0)
      self.baselineDiskState = FirmwareUpgradeDiskState(
        macOSCurrentBytes: facts.macOSCurrentBytes,
        macOSMaximumBytes: facts.macOSMaximumBytes,
        macOSPartitionBytes: facts.macOSPartitionBytes,
        partitionUUIDs: liveSnapshot.partitions.map(\.uuid).sorted()
      )
    }

    func ticket(id: UUID) -> OmarchyFirmwareUpgradeTicket {
      let isResume = existingJournal != nil && existingJournal?.phase != .notStarted
      let canUndo =
        action == .prepare && existingJournal != nil
        && existingJournal?.phase != .notStarted
        && existingJournal?.phase != .postRecoveryComplete
      var changes = [OmarchyFirmwareUpgradeChange]()
      let handoff: [String]
      let summary: String
      let guarantees: [String]

      switch action {
      case .restoreDefault:
        let stubName = existingJournal?.upgradeStubName ?? Self.defaultStubName
        changes.append(
          OmarchyFirmwareUpgradeChange(
            title: "Restore your previous startup disk",
            detail:
              "Sets your startup disk back to your previous default without deleting “\(stubName)”",
            bytes: 0))
        handoff = []
        summary =
          "Restores your previous startup disk so your Mac starts normally again. “\(stubName)” is kept on disk if you want to finish later."
        guarantees = [
          "Stays untouched: your existing “\(original.name)” startup area, shared EFI partition, Linux files, and macOS.",
          "You can still choose Undo Upgrade later to remove only “\(stubName)” and return its space to macOS.",
        ]

      case .undo:
        let stubName = existingJournal?.upgradeStubName ?? Self.defaultStubName
        if undoNeedsDefaultRestore {
          changes.append(
            OmarchyFirmwareUpgradeChange(
              title: "Restore your previous startup disk first",
              detail:
                "Sets your startup disk back to your recorded previous default before deleting “\(stubName)”",
              bytes: 0))
        }
        if undoStubPresent, let stubPartUUID = existingJournal?.stubPartUUID {
          changes.append(
            OmarchyFirmwareUpgradeChange(
              title: "Remove only “\(stubName)”",
              detail:
                "Deletes only the app-created APFS container (\(stubPartUUID)) verified by the upgrade journal",
              bytes: undoReclaimBytes))
        }
        changes.append(
          OmarchyFirmwareUpgradeChange(
            title: "Return space to macOS “\(macOSName)” & retire upgrade record",
            detail:
              "Grows macOS “\(macOSName)” back by \(RemovalText.size(undoReclaimBytes)) and archives firmware-upgrade-272.json",
            bytes: undoReclaimBytes))
        handoff = []
        summary =
          undoStubPresent
          ? "Removes only “\(stubName)” created by this app, returns \(RemovalText.size(undoReclaimBytes)) to macOS “\(macOSName)”, and retires the upgrade record. Your existing “\(original.name)”, shared EFI partition, and Linux files stay untouched."
          : "Returns \(RemovalText.size(undoReclaimBytes)) of unallocated space to macOS “\(macOSName)” and retires the unfinished 27.2 upgrade record. Your existing “\(original.name)”, shared EFI partition, and Linux files stay untouched."
        guarantees = [
          "Stays untouched: your existing “\(original.name)” startup area (\(currentOmarchyFirmware)), shared EFI partition, and all Linux partitions and files.",
          "Stays untouched: your macOS “\(macOSName)” files (macOS grows back to \(RemovalText.size(macOSBytesAfter))).",
          "Unlike Installation → Remove Omarchy… (which deletes all of Omarchy and its files), Undo Upgrade deletes only “\(stubName)” created by this upgrade.",
        ]

      case .prepare:
        let phase = existingJournal?.phase ?? .notStarted
        if phase == .notStarted || phase == .macOSShrunkForStub {
          changes.append(
            OmarchyFirmwareUpgradeChange(
              title: "New 27.2 startup area “\(Self.defaultStubName)”",
              detail: phase == .notStarted
                ? "Sets aside 6.0 GB from macOS “\(macOSName)” · APFS container (shares your existing EFI partition)"
                : "Resumes creating “\(Self.defaultStubName)” in existing 6.0 GB gap (no second shrink)",
              bytes: phase == .notStarted ? Self.stubBytes : 0))
        }
        if phase == .notStarted || phase == .macOSShrunkForStub || phase == .stubCreated {
          changes.append(
            OmarchyFirmwareUpgradeChange(
              title: "Install macOS 27.2 startup files & Recovery app",
              detail:
                "Sets up 27.2 on “\(Self.defaultStubName)” and prepares \(InstallerProductIdentity.appName) for Recovery",
              bytes: 0))
        }
        if phase != .recoveryArmed && phase != .postRecoveryComplete {
          changes.append(
            OmarchyFirmwareUpgradeChange(
              title: "Select “\(Self.defaultStubName)” for Recovery",
              detail:
                "Sets “\(Self.defaultStubName)” as the startup disk so holding the power button opens its paired Recovery",
              bytes: 0))
        } else if phase == .recoveryArmed {
          changes.append(
            OmarchyFirmwareUpgradeChange(
              title: "Confirm “\(Self.defaultStubName)” is selected for Recovery",
              detail:
                "Ensures “\(Self.defaultStubName)” is selected as the startup disk for Recovery",
              bytes: 0))
        }

        handoff = [
          "Shut down your Mac and wait 20 seconds.",
          "Hold the power button until “Loading startup options” appears.",
          "Choose “\(Self.defaultStubName)”, click Continue, then sign in with your macOS account.",
        ]
        if phase == .postRecoveryComplete {
          summary =
            "“\(Self.defaultStubName)” is already enrolled in Recovery. Restart to start Omarchy on 27.2 (no disk changes needed)."
        } else if phase == .recoveryArmed {
          summary =
            "“\(Self.defaultStubName)” is prepared for Recovery. Shut down and choose “\(Self.defaultStubName)” → Continue in Startup Options."
        } else if isResume {
          summary =
            "Found an unfinished 27.2 upgrade for “\(original.name)” (\(currentOmarchyFirmware) → 27.2). Continuing safely from the saved UUID record needs \(RemovalText.size(spaceRequiredBytes)) of additional space from macOS."
        } else {
          summary =
            "Found “\(original.name)” on firmware \(currentOmarchyFirmware) (Omarchy Linux update verified). This prepares macOS 27.2 right here using \(RemovalText.size(spaceRequiredBytes)) from macOS “\(macOSName)” (shared EFI partition), then one password in Recovery finishes the upgrade."
        }
        guarantees = [
          "Your existing “\(original.name)” startup area, shared EFI partition, and Linux partitions are never modified or deleted.",
          "Your macOS “\(macOSName)” files stay as they are, and “\(Self.defaultStubName)” is selected as the startup disk for Recovery so holding the power button opens its paired Recovery.",
          "If you change your mind before Recovery approves it, Undo Upgrade restores your previous startup disk first and removes only “\(Self.defaultStubName)” without touching “\(original.name)” or your Linux files.",
        ]

      case .postRecovery:
        changes.append(
          OmarchyFirmwareUpgradeChange(
            title: "Finish “\(Self.defaultStubName)” startup setup",
            detail:
              "Adds the Omarchy startup icon (.VolumeIcon.icns + FinderInfo) and sets VolBootable=1",
            bytes: 0))
        handoff = [
          "“\(Self.defaultStubName)” is ready in Startup Options.",
          "Boot into Omarchy, test 27.2, and only remove the old startup area once 27.2 is verified.",
        ]
        summary =
          "Ready to install the Omarchy startup logo and mark “\(Self.defaultStubName)” bootable after Recovery."
        guarantees = [
          "Your existing “\(original.name)” startup area, shared EFI partition, and Linux partitions are never modified or deleted.",
          "Your macOS “\(macOSName)” files stay as they are.",
        ]
      }

      return OmarchyFirmwareUpgradeTicket(
        id: id,
        action: action,
        mode: mode,
        isResume: isResume,
        canUndo: canUndo,
        waitingForRecovery: waitingForRecovery,
        boardTarget: boardTarget,
        chip: chip.rawValue,
        macOSVersion: macOSVersion,
        currentOmarchyFirmware: currentOmarchyFirmware,
        macOSName: macOSName,
        oldStubName: original.name,
        upgradeStubName: Self.defaultStubName,
        spaceRequiredBytes: action == .undo ? undoReclaimBytes : spaceRequiredBytes,
        macOSBytesBefore: macOSBytesBefore,
        macOSBytesAfter: macOSBytesAfter,
        plannedChanges: changes,
        untouchedGuarantees: guarantees,
        handoffInstructions: handoff,
        summary: summary
      )
    }
  }

  /// Executes a validated `OmarchyFirmwareUpgradePlan` step-by-step.
  /// NEVER automatically deletes any partition or container on failure; stops,
  /// re-reads live disk state, saves exact created UUIDs, and reports what changed.
  struct OmarchyFirmwareUpgradeExecutor: Sendable {
    let disks: any FirmwareUpgradeOperating

    func execute(
      _ plan: OmarchyFirmwareUpgradePlan,
      authorization: MachineOwnerAuthorization? = nil,
      progress: @escaping @Sendable (String) -> Void = { _ in }
    ) async throws -> OmarchyFirmwareUpgradeReply {
      guard !disks.hasActiveResizeProcess() else {
        throw OmarchyFirmwareUpgradeFailure(
          message:
            "Another macOS APFS disk resize started before upgrade began. Wait for it to finish and try again. Nothing was changed.",
          diskChanged: false,
          safeToRetry: true
        )
      }

      var journal =
        plan.existingJournal
        ?? FirmwareUpgradeJournal(
          mode: plan.mode,
          boardTarget: plan.boardTarget,
          chip: plan.chip.rawValue,
          macOSStoreUUID: plan.macOS.uuid,
          macOSContainerUUID: plan.snapshot.macOSContainerUUID,
          macOSVGID: plan.macOSVGID,
          macOSOriginalBytes: plan.macOSBytesBefore,
          oldStubName: plan.original.name,
          oldStubPartUUID: plan.original.stub.uuid,
          oldStubContainerUUID: plan.originalStubContainerUUID,
          oldStubVGID: plan.original.system.group ?? "",
          oldESPUUID: plan.original.esp.uuid,
          linuxPartUUIDs: plan.original.linux.map(\.uuid)
        )

      if plan.action == .restoreDefault {
        if journal.priorDefaultGroupUUID == nil || journal.priorDefaultGroupUUID?.isEmpty == true {
          journal.priorDefaultGroupUUID = plan.original.system.group ?? plan.macOSVGID
        }
        guard let prior = journal.priorDefaultGroupUUID,
          prior == journal.oldStubVGID || prior == journal.macOSVGID,
          prior != journal.stubVGID
        else {
          throw reportFailure(
            step: "validating previous startup disk",
            rawError:
              "Saved previous startup disk does not match original “\(journal.oldStubName)” or macOS.",
            isResize: false,
            plan: plan,
            journal: journal
          )
        }
        progress(
          FirmwareUpgradeProgressSnapshot(
            isUndo: true, stepIndex: 0, totalSteps: 1, phase: "restoring"
          ).encodedJSONString())
        do {
          try disks.restorePreviousDefaultBoot(
            journal: journal, authorization: authorization, disk: plan.snapshot.disk)
        } catch {
          throw reportFailure(
            step: "restoring your previous startup disk",
            rawError: (error as? OmarchyFirmwareUpgradeFailure)?.message
              ?? error.localizedDescription,
            isResize: false,
            plan: plan,
            journal: journal
          )
        }
        journal.needsDefaultRestore = false
        try disks.saveJournal(journal)
        return OmarchyFirmwareUpgradeReply(
          completed: true,
          diskChanged: false,
          safeToRetry: true,
          canUndo: true,
          message:
            "Restored your previous startup disk. Your Mac will start normally again; “\(journal.upgradeStubName)” is still on disk if you want to finish or undo later."
        )
      }

      if plan.action == .undo {
        var didChangeDisk = false
        // Step U0: Fail-closed verification & restore of previous startup disk BEFORE delete.
        let stubVGID =
          journal.stubVGID
          ?? {
            switch plan.observedStubState {
            case .populatedUnarmed(let vgid, _, _), .populatedArmed(let vgid, _, _): return vgid
            default: return nil
            }
          }()
        let mustCheckDefault =
          plan.undoStubPresent
          && (stubVGID != nil || journal.stubPopulated || journal.recoveryArmed
            || journal.needsDefaultRestore)
        let liveDefault: String?
        if mustCheckDefault {
          do {
            liveDefault = try disks.readCurrentDefaultBootGroupUUID()
          } catch {
            throw reportFailure(
              step: "checking current default startup disk before undoing upgrade",
              rawError: (error as? OmarchyFirmwareUpgradeFailure)?.message
                ?? error.localizedDescription,
              isResize: false,
              plan: plan,
              journal: journal
            )
          }
          guard let liveDefault, !liveDefault.isEmpty else {
            throw reportFailure(
              step: "checking current default startup disk before undoing upgrade",
              rawError:
                "Could not determine the current default startup disk; stopping safely before deleting “\(journal.upgradeStubName)”.",
              isResize: false,
              plan: plan,
              journal: journal
            )
          }
        } else {
          liveDefault = nil
        }

        if plan.undoNeedsDefaultRestore || journal.needsDefaultRestore
          || (stubVGID != nil && !stubVGID!.isEmpty && liveDefault == stubVGID)
        {
          if journal.priorDefaultGroupUUID == nil || journal.priorDefaultGroupUUID?.isEmpty == true
          {
            journal.priorDefaultGroupUUID = plan.original.system.group ?? plan.macOSVGID
          }
          guard let prior = journal.priorDefaultGroupUUID,
            prior == journal.oldStubVGID || prior == journal.macOSVGID,
            prior != stubVGID, prior != journal.stubVGID
          else {
            throw reportFailure(
              step: "validating previous startup disk before undoing upgrade",
              rawError:
                "Saved previous startup disk does not match original “\(journal.oldStubName)” or macOS.",
              isResize: false,
              plan: plan,
              journal: journal
            )
          }
          progress(
            FirmwareUpgradeProgressSnapshot(
              isUndo: true, stepIndex: 0, totalSteps: 3, phase: "restoring"
            ).encodedJSONString())
          do {
            try disks.restorePreviousDefaultBoot(
              journal: journal, authorization: authorization, disk: plan.snapshot.disk)
          } catch {
            throw reportFailure(
              step: "restoring your previous startup disk before undoing upgrade",
              rawError: (error as? OmarchyFirmwareUpgradeFailure)?.message
                ?? error.localizedDescription,
              isResize: false,
              plan: plan,
              journal: journal
            )
          }
          journal.needsDefaultRestore = false
          try disks.saveJournal(journal)
        }

        // Step U1: Delete ONLY the journal-proven `Omarchy 27.2` container if still present.
        if let stubPartUUID = journal.stubPartUUID,
          let stubContainerUUID = journal.stubContainerUUID
        {
          let liveSnap = try disks.snapshot()
          if liveSnap.partitions.contains(where: { $0.uuid == stubPartUUID }) {
            progress(
              FirmwareUpgradeProgressSnapshot(
                isUndo: true, stepIndex: 0, totalSteps: 3, phase: "removing"
              ).encodedJSONString())
            do {
              try disks.deleteUpgradeStubContainer(
                stubPartUUID: stubPartUUID,
                stubContainerUUID: stubContainerUUID,
                macOSStoreUUID: journal.macOSStoreUUID,
                macOSContainerUUID: journal.macOSContainerUUID,
                oldStubPartUUID: journal.oldStubPartUUID,
                oldStubContainerUUID: journal.oldStubContainerUUID,
                stubName: journal.upgradeStubName,
                disk: plan.snapshot.disk
              )
            } catch {
              throw reportFailure(
                step: "removing “\(journal.upgradeStubName)”",
                rawError: (error as? OmarchyFirmwareUpgradeFailure)?.message
                  ?? error.localizedDescription,
                isResize: false,
                plan: plan,
                journal: journal
              )
            }
            didChangeDisk = true
          }
        }

        // Step U2: Grow macOS back to reclaim the freed space.
        progress(
          FirmwareUpgradeProgressSnapshot(
            isUndo: true, stepIndex: 1, totalSteps: 3, phase: "growing"
          ).encodedJSONString())
        do {
          try disks.growMacOSAfterUndo(
            macOSPartUUID: journal.macOSStoreUUID,
            macOSContainerUUID: journal.macOSContainerUUID,
            absentStubPartUUID: journal.stubPartUUID,
            disk: plan.snapshot.disk
          )
        } catch {
          throw reportFailure(
            step:
              "growing macOS “\(plan.macOSName)” back after removing “\(journal.upgradeStubName)”",
            rawError: (error as? OmarchyFirmwareUpgradeFailure)?.message
              ?? error.localizedDescription,
            isResize: true,
            plan: plan,
            journal: journal
          )
        }
        didChangeDisk = true

        // Step U3: Retire the upgrade journal only after stub is gone and macOS is grown back.
        progress(
          FirmwareUpgradeProgressSnapshot(
            isUndo: true, stepIndex: 2, totalSteps: 3, phase: "cleaning"
          ).encodedJSONString())
        do {
          try disks.retireJournal(reason: "undo")
        } catch {
          throw reportFailure(
            step: "retiring the 27.2 upgrade record",
            rawError: (error as? OmarchyFirmwareUpgradeFailure)?.message
              ?? error.localizedDescription,
            isResize: false,
            plan: plan,
            journal: journal
          )
        }

        return OmarchyFirmwareUpgradeReply(
          completed: true,
          diskChanged: didChangeDisk,
          safeToRetry: true,
          canUndo: false,
          message:
            "Undid the 27.2 firmware upgrade: removed only “\(journal.upgradeStubName)”, returned the space to macOS “\(plan.macOSName)”, and retired the upgrade record. Your existing “\(journal.oldStubName)”, shared EFI partition, and Linux files were not touched."
        )
      }

      if plan.action == .postRecovery {
        progress("Setting startup icon and VolBootable=1 on “\(journal.upgradeStubName)”…")
        do {
          try disks.applyPostRecoveryLogoAndBootable(journal: journal, disk: plan.snapshot.disk)
        } catch {
          throw reportFailure(
            step: "post-recovery logo and VolBootable setup",
            rawError: (error as? OmarchyFirmwareUpgradeFailure)?.message
              ?? error.localizedDescription,
            isResize: false,
            plan: plan,
            journal: journal
          )
        }
        journal.phase = .postRecoveryComplete
        try disks.saveJournal(journal)
        return OmarchyFirmwareUpgradeReply(
          completed: true,
          diskChanged: true,
          safeToRetry: true,
          message:
            "“\(journal.upgradeStubName)” now has its Omarchy startup icon and VolBootable=1 verified.",
          handoffInstructions: plan.ticket(id: UUID()).handoffInstructions
        )
      }

      // Already enrolled in Recovery: do not overwrite or re-arm.
      if journal.phase == .postRecoveryComplete {
        try disks.saveJournal(journal)
        return OmarchyFirmwareUpgradeReply(
          completed: true,
          diskChanged: false,
          safeToRetry: true,
          message:
            "“\(journal.upgradeStubName)” is already enrolled in Recovery. Restart to start Omarchy on 27.2.",
          handoffInstructions: [
            "Restart your Mac to start Omarchy on 27.2.",
            "If it doesn’t start, hold the power button and choose “\(journal.oldStubName)” (or macOS).",
          ]
        )
      }

      // Already armed and waiting for Recovery: ensure 27.2 IS selected as the default
      // startup disk so holding the power button opens 27.2's paired Recovery (fresh-install order).
      if journal.phase == .recoveryArmed {
        if let stubVGID = journal.stubVGID,
          (try? disks.readCurrentDefaultBootGroupUUID()) != stubVGID
        {
          progress(
            FirmwareUpgradeProgressSnapshot(
              isUndo: false, stepIndex: 3, totalSteps: 4, phase: "finishing"
            ).encodedJSONString())
          journal.needsDefaultRestore = true
          try disks.saveJournal(journal)
          try disks.armUpgradeForRecovery(
            journal: journal, authorization: authorization, disk: plan.snapshot.disk)
        }
        try disks.saveJournal(journal)
        return OmarchyFirmwareUpgradeReply(
          completed: true,
          diskChanged: false,
          safeToRetry: true,
          canUndo: true,
          message:
            "“\(journal.upgradeStubName)” is ready for Recovery. Shut down, hold the power button, and choose “\(journal.upgradeStubName)” → Continue.",
          handoffInstructions: plan.ticket(id: UUID()).handoffInstructions
        )
      }

      // === STEP 1: Shrink macOS by 6 GB and create bare `Omarchy 27.2` APFS container ===
      if journal.phase == .notStarted {
        progress(
          FirmwareUpgradeProgressSnapshot(
            isUndo: false, stepIndex: 0, totalSteps: 4, phase: "resizing"
          ).encodedJSONString())
        let targetBytes = plan.macOSBytesBefore - OmarchyFirmwareUpgradePlan.stubBytes
        do {
          try disks.shrinkMacOS(
            macOSPartUUID: plan.macOS.uuid, toBytes: targetBytes, disk: plan.snapshot.disk)
        } catch {
          if let live = try? disks.readDiskState(
            macOSPartUUID: plan.macOS.uuid, disk: plan.snapshot.disk),
            live.macOSCurrentBytes < plan.baselineDiskState.macOSCurrentBytes
          {
            let freeGap =
              live.macOSMaximumBytes > live.macOSCurrentBytes
              ? live.macOSMaximumBytes - live.macOSCurrentBytes : 0
            if freeGap + OmarchyFirmwareUpgradePlan.alignmentToleranceBytes
              >= OmarchyFirmwareUpgradePlan.stubBytes
            {
              journal.phase = .macOSShrunkForStub
              try? disks.saveJournal(journal)
            }
          }
          throw reportFailure(
            step: "shrinking macOS by 6.0 GB for “\(journal.upgradeStubName)”",
            rawError: (error as? OmarchyFirmwareUpgradeFailure)?.message
              ?? error.localizedDescription,
            isResize: true,
            plan: plan,
            journal: journal
          )
        }
        journal.phase = .macOSShrunkForStub
        try disks.saveJournal(journal)
      }

      if journal.phase == .macOSShrunkForStub {
        progress(
          FirmwareUpgradeProgressSnapshot(
            isUndo: false, stepIndex: 1, totalSteps: 4, phase: "creating"
          ).encodedJSONString())
        let beforeSnap = try disks.snapshot()
        let beforeParts = Set(beforeSnap.partitions.map(\.uuid))
        let beforeContainers = Set(beforeSnap.containers.map(\.uuid))
        let created: CreatedUpgradeStub
        do {
          created = try disks.addUpgradeAPFSStub(
            macOSPartUUID: plan.macOS.uuid,
            stubName: journal.upgradeStubName,
            beforePartitionUUIDs: beforeParts,
            beforeContainerUUIDs: beforeContainers,
            disk: plan.snapshot.disk
          )
        } catch {
          throw reportFailure(
            step: "creating APFS container “\(journal.upgradeStubName)”",
            rawError: (error as? OmarchyFirmwareUpgradeFailure)?.message
              ?? error.localizedDescription,
            isResize: false,
            plan: plan,
            journal: journal
          )
        }
        journal.stubPartUUID = created.partUUID
        journal.stubContainerUUID = created.containerUUID
        journal.phase = .stubCreated
        try disks.saveJournal(journal)
      }

      // === STEP 2: Native 27.2 stub build (`AppleStubBuilder`) + Mach-O Stage 1 + Recovery ===
      if journal.phase == .stubCreated {
        guard let readiness = plan.readiness, let espFiles = plan.readinessFiles else {
          throw OmarchyFirmwareUpgradeFailure(
            message:
              "Verified Omarchy readiness files were missing before staging 27.2. Nothing was deleted.",
            diskChanged: true,
            safeToRetry: false
          )
        }
        if journal.priorDefaultGroupUUID == nil {
          journal.priorDefaultGroupUUID = try? disks.readCurrentDefaultBootGroupUUID()
        }
        progress(
          FirmwareUpgradeProgressSnapshot(
            isUndo: false, stepIndex: 2, totalSteps: 4, phase: "downloading"
          ).encodedJSONString())
        let populated: PopulatedUpgradeStub
        do {
          populated = try await disks.populateStubAndRecovery(
            journal: journal,
            readiness: readiness,
            espFiles: espFiles,
            authorization: authorization,
            disk: plan.snapshot.disk
          ) { snapshot in
            progress(snapshot.encodedJSONString())
          }
        } catch {
          throw reportFailure(
            step: "installing 27.2 startup files and Recovery app on “\(journal.upgradeStubName)”",
            rawError: (error as? OmarchyFirmwareUpgradeFailure)?.message
              ?? error.localizedDescription,
            isResize: false,
            plan: plan,
            journal: journal
          )
        }
        journal.stubVGID = populated.stubVGID
        journal.stubSystemUUID = populated.stubSystemUUID
        journal.stubPrebootUUID = populated.stubPrebootUUID
        journal.stubPopulated = true
        journal.phase = .stubPopulated
        try disks.saveJournal(journal)
      }

      // === STEP 3: Two-step arming (bless 27.2 → hide → restore recorded prior default → verify) ===
      if journal.phase == .stubPopulated {
        if journal.priorDefaultGroupUUID == nil {
          let detectedPrior: String?
          do {
            detectedPrior = try disks.readCurrentDefaultBootGroupUUID()
          } catch {
            throw reportFailure(
              step: "reading current startup disk before arming “\(journal.upgradeStubName)”",
              rawError: (error as? OmarchyFirmwareUpgradeFailure)?.message
                ?? error.localizedDescription,
              isResize: false,
              plan: plan,
              journal: journal
            )
          }
          guard let detectedPrior, !detectedPrior.isEmpty else {
            throw reportFailure(
              step: "reading current startup disk before arming “\(journal.upgradeStubName)”",
              rawError:
                "Could not determine the current startup disk group UUID; refusing to run bless without a verified fallback default.",
              isResize: false,
              plan: plan,
              journal: journal
            )
          }
          journal.priorDefaultGroupUUID = detectedPrior
        }
        // Record `priorDefaultGroupUUID` and `needsDefaultRestore = true` before
        // blessing `Omarchy 27.2`. `Omarchy 27.2` stays default until Recovery
        // approves it, while Undo and Restore Startup Disk put the old default back.
        journal.needsDefaultRestore = true
        try disks.saveJournal(journal)
        progress(
          FirmwareUpgradeProgressSnapshot(
            isUndo: false, stepIndex: 3, totalSteps: 4, phase: "finishing"
          ).encodedJSONString())
        do {
          try disks.armUpgradeForRecovery(
            journal: journal, authorization: authorization, disk: plan.snapshot.disk)
        } catch {
          throw reportFailure(
            step: "preparing “\(journal.upgradeStubName)” for Recovery",
            rawError: (error as? OmarchyFirmwareUpgradeFailure)?.message
              ?? error.localizedDescription,
            isResize: false,
            plan: plan,
            journal: journal
          )
        }
        journal.recoveryArmed = true
        journal.phase = .recoveryArmed
        try disks.saveJournal(journal)
      }

      return OmarchyFirmwareUpgradeReply(
        completed: true,
        diskChanged: true,
        safeToRetry: true,
        canUndo: true,
        message:
          "macOS 27.2 is ready on “\(journal.upgradeStubName)”. Shut down, hold the power button, choose “\(journal.upgradeStubName)” → Continue, and sign in with your macOS account.",
        handoffInstructions: plan.ticket(id: UUID()).handoffInstructions
      )
    }

    private func reportFailure(
      step: String,
      rawError: String,
      isResize: Bool,
      plan: OmarchyFirmwareUpgradePlan,
      journal: FirmwareUpgradeJournal
    ) -> OmarchyFirmwareUpgradeFailure {
      let live = try? disks.readDiskState(
        macOSPartUUID: plan.macOS.uuid, disk: plan.snapshot.disk)
      var diskChanged = journal.phase != .notStarted
      var stateLines = [String]()
      var guidance = [String]()
      var safeToRetry = true
      let canUndo =
        journal.phase != .notStarted && journal.phase != .postRecoveryComplete

      if let live {
        let sizeChanged = live.macOSCurrentBytes != plan.baselineDiskState.macOSCurrentBytes
        let partsChanged = live.partitionUUIDs != plan.baselineDiskState.partitionUUIDs
        let trapped =
          live.macOSPartitionBytes > live.macOSCurrentBytes
          && live.macOSPartitionBytes - live.macOSCurrentBytes
            > OmarchyFirmwareUpgradePlan.alignmentToleranceBytes
        if sizeChanged || partsChanged || trapped { diskChanged = true }

        if trapped {
          safeToRetry = false
          stateLines.append(
            "Your macOS APFS container (\(RemovalText.size(live.macOSCurrentBytes))) is smaller than its partition (\(RemovalText.size(live.macOSPartitionBytes))) — trapped space."
          )
          guidance.append(
            "Restart macOS and run Disk Utility First Aid before retrying. Do not use Installation → Remove Omarchy… unless you want to delete all of Omarchy and its files."
          )
        } else if !diskChanged {
          stateLines.append(
            "Verified live disk state: nothing changed on disk (macOS is still \(RemovalText.size(live.macOSCurrentBytes)), all partitions untouched)."
          )
        } else {
          let freeGap =
            live.macOSMaximumBytes > live.macOSCurrentBytes
            ? live.macOSMaximumBytes - live.macOSCurrentBytes : 0
          stateLines.append(
            "Verified live disk state: macOS is now \(RemovalText.size(live.macOSCurrentBytes)) (free gap after macOS: \(RemovalText.size(freeGap))). Saved progress at step “\(journal.phase.rawValue)”."
          )
          guidance.append(
            plan.action == .undo
              ? "Click Undo Upgrade again to continue cleaning up “\(journal.upgradeStubName)” from where it stopped without touching “\(journal.oldStubName)” or your Linux files."
              : "You can safely reopen Upgrade Firmware to resume from step “\(journal.phase.rawValue)” without shrinking macOS twice, or click Undo Upgrade to remove only “\(journal.upgradeStubName)” and return its space to macOS without touching “\(journal.oldStubName)” or your Linux files."
          )
        }
      } else {
        stateLines.append(
          "Nothing was deleted automatically. Progress saved at “\(journal.phase.rawValue)”."
        )
      }

      if isResize {
        let diag = FirmwareUpgradeDiagnostics.explainResizeError(rawError)
        stateLines.insert(diag.cause, at: 0)
        guidance.append(contentsOf: diag.steps)
      } else {
        stateLines.insert(
          "\(plan.action == .undo ? "Undo upgrade" : "Upgrade") stopped during \(step): \(rawError)",
          at: 0)
      }

      return OmarchyFirmwareUpgradeFailure(
        message: stateLines.joined(separator: " "),
        diskChanged: diskChanged,
        safeToRetry: safeToRetry,
        canUndo: canUndo,
        guidance: guidance
      )
    }
  }
#endif
