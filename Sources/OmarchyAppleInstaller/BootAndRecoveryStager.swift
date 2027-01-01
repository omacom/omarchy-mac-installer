#if os(macOS)
  import CryptoKit
  import Darwin
  import Foundation
  import RecoveryAccountCore

  /// Errors raised by `BootAndRecoveryStager` during Stage 1 construction,
  /// per-board ESP layout selection/application, in-session `install.conf`
  /// staging, or fresh Recovery staging.
  public enum BootAndRecoveryStagingError: Error, Equatable, Sendable {
    case invalidUUID(String)
    case invalidStage2Path(String)
    case invalidProxyWindow(UInt32)
    case missingStackbotTail
    case invalidStage1ConfigBlock(String)
    case invalidMachOStage1(String)
    case invalidLegacyM1N1Input(String)
    case invalidCommonStage1Policy(String)
    case unsupportedBootStrategy(String)
    case invalidESPMemberPath(String)
    case missingRequiredESPMember(String)
    case unsafeESPPath(String)
    case invalidSigningRequirement(String)
    case liveTargetVerificationFailed(String)
    case recoveryStagingFailed(String)
    case recoveryStagingRollbackFailed(original: String, rollback: String)
    case installConfFailed(InSessionInstallConfError)
  }

  /// Recovery enrollment boot mode matching `omarchy_recovery.py` `BOOT_MODES`
  /// and `RecoveryInstallData.stage1Payload`.
  public enum RecoveryBootMode: String, Codable, Equatable, Sendable {
    case raw
    case standard = "macho-standard"
    case macho

    public var isMachO: Bool {
      self == .macho || self == .standard
    }

    /// Single source of truth for chip / device / boot-mode compatibility shared
    /// by `BootAndRecoveryStager.stageFreshRecovery` and `RecoveryBundleInventory`.
    public func isCompatible(withChipID chipID: UInt64, deviceIdentifier: String?) -> Bool {
      let usesWindow = AuraStage1Format.usesExecuteWindow(chipID: chipID)
      if !usesWindow {
        return self == .raw || self == .standard
      }
      if deviceIdentifier == "apple,j700" {
        return self == .raw || self == .macho
      }
      return self == .macho
    }

    public var stage1PayloadRelativePath: String {
      switch self {
      case .raw:
        return "raw/aura-raw.bin"
      case .standard, .macho:
        return "macho/aura-boot.macho"
      }
    }

    public var stage2ESPPath: String {
      switch self {
      case .raw, .standard:
        return AuraStage1Format.standardStage2Path
      case .macho:
        return AuraStage1Format.confinedStage2Path
      }
    }

    /// Maximum byte size accepted for a staged Stage 1 boot object.
    public static let maxStage1PayloadBytes = 256 << 20
  }

  /// Qualification policy carried in image metadata (`aurora_stage1`) gating
  /// use of the common raw Aurora Stage 1 (`esp/aurora/stage1.bin`).
  public struct CommonStage1Policy: Equatable, Sendable {
    public static let expectedKind = "common-raw-v1"

    public let kind: String
    public let qualifiedMachines: [String: [String]]

    public init(
      kind: String = CommonStage1Policy.expectedKind, qualifiedMachines: [String: [String]]
    ) {
      self.kind = kind
      self.qualifiedMachines = qualifiedMachines
    }

    public func isAllowed(deviceClass: String, osFirmware: String) throws -> Bool {
      guard kind == Self.expectedKind else {
        throw BootAndRecoveryStagingError.invalidCommonStage1Policy(
          "unsupported common Stage 1 policy kind"
        )
      }
      return qualifiedMachines[deviceClass]?.contains(osFirmware) ?? false
    }

    public static func parse(from rawObject: Any?) throws -> CommonStage1Policy? {
      guard let rawObject else { return nil }
      guard let dict = rawObject as? [String: Any],
        Set(dict.keys) == ["kind", "qualified_machines"],
        let kind = dict["kind"] as? String,
        kind == expectedKind,
        let rawMachines = dict["qualified_machines"] as? [String: Any]
      else {
        throw BootAndRecoveryStagingError.invalidCommonStage1Policy(
          "invalid common Stage 1 qualification contract"
        )
      }
      var qualified = [String: [String]]()
      for (machine, value) in rawMachines {
        guard let versions = value as? [String] else {
          throw BootAndRecoveryStagingError.invalidCommonStage1Policy(
            "invalid qualified Stage 1 firmware list for \(machine)"
          )
        }
        qualified[machine] = versions
      }
      return CommonStage1Policy(kind: kind, qualifiedMachines: qualified)
    }
  }

  /// Qualification policy carried in image metadata (`aura_macho_stage1`)
  /// gating Mach-O Stage 1 (`esp/aurora/stage1.macho`) per board and OS
  /// firmware version, evaluated after confined Mach-O resolution and checked
  /// again prior to Stage 1 boot-object emission.
  public struct MachOStage1Policy: Equatable, Sendable {
    public static let expectedKind = "aura-macho-v1"
    /// Boards that must not select or emit macOS 27.2 Mach-O Stage 1 unless
    /// the image metadata explicitly qualifies them in `aura_macho_stage1`.
    public static let boardsRequiringExplicit272Qualification: Set<String> = [
      "j773gap"
    ]

    public let kind: String
    public let qualifiedMachines: [String: [String]]

    public init(
      kind: String = MachOStage1Policy.expectedKind,
      qualifiedMachines: [String: [String]]
    ) {
      self.kind = kind
      self.qualifiedMachines = qualifiedMachines
    }

    public func isAllowed(deviceClass: String, osFirmware: String) throws -> Bool {
      guard kind == Self.expectedKind else {
        throw BootAndRecoveryStagingError.invalidMachOStage1(
          "unsupported Mach-O Stage 1 policy kind"
        )
      }
      return qualifiedMachines[deviceClass.lowercased()]?.contains(osFirmware) ?? false
    }

    public static func allows272(
      deviceClass: String,
      policy: MachOStage1Policy?
    ) throws -> Bool {
      let normalized = deviceClass.lowercased()
      if let policy {
        return try policy.isAllowed(deviceClass: normalized, osFirmware: "27.2")
      }
      return !boardsRequiringExplicit272Qualification.contains(normalized)
    }

    public static func parse(from rawObject: Any?) throws -> MachOStage1Policy? {
      guard let rawObject, !(rawObject is NSNull) else { return nil }
      guard let dict = rawObject as? [String: Any],
        Set(dict.keys) == ["kind", "qualified_machines"],
        let kind = dict["kind"] as? String,
        kind == expectedKind,
        let rawMachines = dict["qualified_machines"] as? [String: Any]
      else {
        throw BootAndRecoveryStagingError.invalidMachOStage1(
          "invalid Mach-O Stage 1 qualification contract"
        )
      }
      var qualified = [String: [String]]()
      for (machine, value) in rawMachines {
        guard let versions = value as? [String] else {
          throw BootAndRecoveryStagingError.invalidMachOStage1(
            "invalid qualified Mach-O Stage 1 firmware list for \(machine)"
          )
        }
        qualified[machine.lowercased()] = versions
      }
      return MachOStage1Policy(kind: kind, qualifiedMachines: qualified)
    }
  }

  /// Raw Aurora Stage 1 descriptor (board-specific or common raw).
  public struct AuroraBoardStage1Spec: Equatable, Sendable {
    public let member: String
    public let proxyWindowMs: UInt32
    public let osFirmware: String?
    public let macDescription: String

    public init(
      member: String,
      proxyWindowMs: UInt32,
      osFirmware: String?,
      macDescription: String
    ) {
      self.member = member
      self.proxyWindowMs = proxyWindowMs
      self.osFirmware = osFirmware
      self.macDescription = macDescription
    }
  }

  /// Mach-O Stage 1 + Stage 2 member selection shared by confined (execute-window
  /// M4/A18 Pro/M5+) and standard unpadded (M1–M3) strategies.
  public struct MachOStage1Selection: Equatable, Sendable {
    public let stage1Member: String
    public let stage2Member: String

    public init(stage1Member: String, stage2Member: String) {
      self.stage1Member = stage1Member
      self.stage2Member = stage2Member
    }
  }

  public typealias ConfinedStage1Selection = MachOStage1Selection
  public typealias StandardMachOStage1Selection = MachOStage1Selection

  /// Selected Stage 1 boot-object strategy covering all supported paths.
  public enum Stage1BootStrategy: Equatable, Sendable {
    case confinedMachO(ConfinedStage1Selection)
    case standardMachO(StandardMachOStage1Selection)
    case commonAuroraRaw(AuroraBoardStage1Spec)
    case boardAuroraRaw(AuroraBoardStage1Spec)
    case legacyM1N1

    public var bootMode: RecoveryBootMode {
      switch self {
      case .confinedMachO:
        return .macho
      case .standardMachO:
        return .standard
      case .commonAuroraRaw, .boardAuroraRaw, .legacyM1N1:
        return .raw
      }
    }

    public var isCommonAuroraRaw: Bool {
      if case .commonAuroraRaw = self { return true }
      return false
    }

    public var confinedSelection: ConfinedStage1Selection? {
      if case .confinedMachO(let selection) = self { return selection }
      return nil
    }

    public var boardAuroraSpec: AuroraBoardStage1Spec? {
      switch self {
      case .boardAuroraRaw(let spec):
        return spec
      default:
        return nil
      }
    }
  }

  /// Exact port of `omarchy_asahi.py` Stage 1 strategy resolution, blank-config
  /// Aurora Stage 1 fill, `.28/m1n1.py` + `.28/osinstall.py` legacy chainload
  /// appends, J613/common Aurora raw, and confined Mach-O (delegating Mach-O
  /// validation/expansion/retargeting to `RecoveryAccountCore.AuraStage1`).
  public enum Stage1BootObjectBuilder {
    public static let espSourcePrefix = "esp"
    public static let standardStage2Member = "esp/m1n1/boot.bin"
    public static let commonStage1Member = "esp/aurora/stage1.bin"
    public static let machoStage1Member = "esp/aurora/stage1.macho"
    public static let maxConfinedStage2Bytes = Int(ExecuteWindow.auraSlot)  // 16 MiB
    public static let maxStandardStage2Bytes = 256 << 20  // 256 MiB
    public static let maxProxyWindowMs: UInt32 = 99_999
    public static let placeholderUUID = "00000000-0000-0000-0000-000000000000"

    static let stage1Magic = Data("AURORA-S1-CFG01\0".utf8)
    static let stackbotTail = Data("STACKBOT".utf8)
    static let stage1BodyBytes = 4 + 4 + 40 + 192  // 240 bytes
    static let stage1BlockBytes = 16 + stage1BodyBytes + 4  // 260 bytes
    static let fdtMagic: [UInt8] = [0xD0, 0x0D, 0xFE, 0xED]
    static let fdtMinimumHeaderBytes = 40

    private static let canonicalLowercaseUUIDPattern =
      #"\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z"#

    public static let commonStage1 = AuroraBoardStage1Spec(
      member: commonStage1Member,
      proxyWindowMs: 0,
      osFirmware: nil,
      macDescription: "all admitted Apple Silicon Macs"
    )

    public static let boardStage1Table: [String: AuroraBoardStage1Spec] = [
      "j613ap": AuroraBoardStage1Spec(
        member: "esp/aurora/stage1-j613.bin",
        proxyWindowMs: 0,
        osFirmware: "26.6.2",
        macDescription: "a 13-inch M3 MacBook Air on macOS 26.6.2"
      )
    ]

    public static let preMachOStage1Table: [String: AuroraBoardStage1Spec] = [
      "j700ap": AuroraBoardStage1Spec(
        member: "esp/aurora/stage1-j700.bin",
        proxyWindowMs: 5_000,
        osFirmware: nil,
        macDescription: "the MacBook Neo"
      )
    ]

    public static let preMachOStage2Table: [String: String] = [
      "j700ap": "esp/m1n1/boot-j700.bin"
    ]

    /// Selects which Stage 1 boot-object path applies to this Mac, chip ID,
    /// OS firmware, and payload ESP member set. Pass `allowStandardMachO: false`
    /// only when verifying a historical pre-Wave-1C raw checkpoint layout.
    public static func resolveStrategy(
      deviceClass: String,
      chipID: UInt64?,
      osFirmware: String,
      espMembers: [String],
      commonStage1Policy: CommonStage1Policy? = nil,
      machoStage1Policy: MachOStage1Policy? = nil,
      nativeRecoveryGUI: Bool = true,
      allowStandardMachO: Bool = true
    ) throws -> Stage1BootStrategy {
      let memberSet = Set(espMembers)
      let policyAllowed =
        try commonStage1Policy?.isAllowed(deviceClass: deviceClass, osFirmware: osFirmware) ?? false
      let commonAllowed = memberSet.contains(commonStage1Member) && policyAllowed

      let confined = try resolveConfinedStage1(
        deviceClass: deviceClass,
        chipID: chipID,
        members: memberSet
      )
      if let confined {
        guard !commonAllowed else {
          throw BootAndRecoveryStagingError.unsupportedBootStrategy(
            "an M4, A18 Pro or later Mac never boots the raw common Stage 1"
          )
        }
        guard nativeRecoveryGUI else {
          throw BootAndRecoveryStagingError.unsupportedBootStrategy(
            "an M4, A18 Pro or later Mac needs the native Recovery"
          )
        }
        let strategy = Stage1BootStrategy.confinedMachO(confined)
        try verifyMachOQualification(
          strategy: strategy,
          deviceClass: deviceClass,
          osFirmware: osFirmware,
          machoStage1Policy: machoStage1Policy
        )
        return strategy
      }

      if allowStandardMachO,
        nativeRecoveryGUI,
        chipID != nil,
        memberSet.contains(machoStage1Member),
        memberSet.contains(standardStage2Member)
      {
        let strategy = Stage1BootStrategy.standardMachO(
          StandardMachOStage1Selection(
            stage1Member: machoStage1Member,
            stage2Member: standardStage2Member
          )
        )
        try verifyMachOQualification(
          strategy: strategy,
          deviceClass: deviceClass,
          osFirmware: osFirmware,
          machoStage1Policy: machoStage1Policy
        )
        return strategy
      }

      if commonAllowed {
        guard memberSet.contains(standardStage2Member) else {
          throw BootAndRecoveryStagingError.missingRequiredESPMember(standardStage2Member)
        }
        return .commonAuroraRaw(commonStage1)
      }

      if let board = resolveBoardStage1(
        deviceClass: deviceClass,
        osFirmware: osFirmware,
        members: memberSet
      ) {
        guard memberSet.contains(board.member) else {
          throw BootAndRecoveryStagingError.missingRequiredESPMember(board.member)
        }
        return .boardAuroraRaw(board)
      }

      if osFirmware == "27.2" {
        throw BootAndRecoveryStagingError.unsupportedBootStrategy(
          "macOS 27.2 requires an Aurora Stage 1 boot strategy for \(deviceClass)"
        )
      }

      return .legacyM1N1
    }

    /// Enforces `aura_macho_stage1` board/firmware qualification on Mach-O
    /// Stage 1 strategies both during preflight resolution and immediately
    /// before writing the Stage 1 boot object. Boards listed in
    /// `MachOStage1Policy.boardsRequiringExplicit272Qualification` fail closed
    /// on 27.2 when `aura_macho_stage1` is omitted from image metadata.
    public static func verifyMachOQualification(
      strategy: Stage1BootStrategy,
      deviceClass: String,
      osFirmware: String,
      machoStage1Policy: MachOStage1Policy?
    ) throws {
      switch strategy {
      case .confinedMachO, .standardMachO:
        if osFirmware == "27.2" {
          guard
            try MachOStage1Policy.allows272(
              deviceClass: deviceClass,
              policy: machoStage1Policy
            )
          else {
            throw BootAndRecoveryStagingError.unsupportedBootStrategy(
              "Mach-O Stage 1 is not qualified for \(deviceClass) on macOS \(osFirmware)"
            )
          }
        } else if let machoStage1Policy,
          !(try machoStage1Policy.isAllowed(deviceClass: deviceClass, osFirmware: osFirmware))
        {
          throw BootAndRecoveryStagingError.unsupportedBootStrategy(
            "Mach-O Stage 1 is not qualified for \(deviceClass) on macOS \(osFirmware)"
          )
        }
      case .commonAuroraRaw, .boardAuroraRaw, .legacyM1N1:
        break
      }
    }

    public static func resolveBoardStage1(
      deviceClass: String,
      osFirmware: String,
      members: Set<String>
    ) -> AuroraBoardStage1Spec? {
      var candidate = boardStage1Table[deviceClass]
      if candidate == nil, !members.contains(machoStage1Member) {
        candidate = preMachOStage1Table[deviceClass]
      }
      guard let board = candidate else { return nil }
      if let requiredFirmware = board.osFirmware, requiredFirmware != osFirmware {
        return nil
      }
      return board
    }

    public static func resolveConfinedStage1(
      deviceClass: String,
      chipID: UInt64?,
      members: Set<String>
    ) throws -> ConfinedStage1Selection? {
      let preMachO = preMachOStage1Table[deviceClass]
      let usesWindow = chipID.map { AuraStage1Format.usesExecuteWindow(chipID: $0) } ?? false
      if boardStage1Table[deviceClass] != nil || !usesWindow {
        if let preMachO, members.contains(machoStage1Member) {
          throw BootAndRecoveryStagingError.unsupportedBootStrategy(
            "\(preMachO.macDescription) boots \(machoStage1Member), but its chip was not read as one with an execute window"
          )
        }
        return nil
      }
      guard members.contains(machoStage1Member) else {
        if preMachO != nil {
          return nil
        }
        throw BootAndRecoveryStagingError.missingRequiredESPMember(machoStage1Member)
      }
      let board =
        deviceClass.hasSuffix("ap") ? String(deviceClass.dropLast(2)) : deviceClass
      let boardSpecificStage2 = "\(espSourcePrefix)/m1n1/boot-ctxr-\(board).bin"
      let sharedStage2 = "\(espSourcePrefix)/\(AuraStage1Format.confinedStage2Path)"
      let stage2Member: String
      if members.contains(boardSpecificStage2) {
        stage2Member = boardSpecificStage2
      } else if members.contains(sharedStage2) {
        stage2Member = sharedStage2
      } else {
        throw BootAndRecoveryStagingError.missingRequiredESPMember(sharedStage2)
      }
      return ConfinedStage1Selection(
        stage1Member: machoStage1Member,
        stage2Member: stage2Member
      )
    }

    // MARK: - Path 1 & 3: Blank-Config Aurora Raw Stage 1 Fill (Common & Board-Specific)

    /// Fills an Aurora raw Stage 1 image's single version-1 config block in
    /// place (`omarchy_asahi.py:742-790`), preserving length and `STACKBOT`
    /// tail while enforcing proxy window (`0...99_999 ms`) and boundary checks.
    public static func fillAuroraStage1(
      image: Data,
      espUUID: String,
      stage2Path: String,
      proxyWindowMs: UInt32
    ) throws -> Data {
      guard image.count >= stackbotTail.count,
        image.suffix(stackbotTail.count) == stackbotTail
      else {
        throw BootAndRecoveryStagingError.missingStackbotTail
      }
      let filled = try fillStage1ConfigBlock(
        in: image,
        espUUID: espUUID,
        stage2Path: stage2Path,
        proxyWindowMs: proxyWindowMs,
        allowedRange: 0..<(image.count - stackbotTail.count)
      )
      do {
        let parsed = try Stage1Configuration.read(filled)
        guard parsed.espUUID == espUUID, parsed.stage2Path == stage2Path else {
          throw BootAndRecoveryStagingError.invalidStage1ConfigBlock(
            "Stage 1 config readback did not match written values"
          )
        }
      } catch let error as BootAndRecoveryStagingError {
        throw error
      } catch {
        throw BootAndRecoveryStagingError.invalidStage1ConfigBlock(
          "Stage 1 config verification failed: \(error.localizedDescription)"
        )
      }
      return filled
    }

    /// Pre-mutation dry-run check for a raw Aurora Stage 1 image using the
    /// placeholder UUID (`omarchy_asahi.py:880-887`).
    public static func validateRawAuroraStage1(
      image: Data,
      nextObject: String = AuraStage1Format.standardStage2Path,
      proxyWindowMs: UInt32
    ) throws {
      _ = try fillAuroraStage1(
        image: image,
        espUUID: placeholderUUID,
        stage2Path: nextObject,
        proxyWindowMs: proxyWindowMs
      )
    }

    // MARK: - Path 2: Legacy m1n1 Chainload Appends

    /// Builds a legacy `m1n1` boot object matching `.28/osinstall.py:181-202`
    /// and `.28/m1n1.py:3-11`: appends `chosen.asahi,efi-system-partition=...`,
    /// optional `chainload=...`, newlines, and 4 trailing NUL bytes.
    ///
    /// `extraVariables`, `dtbs`, and `uBoot` are non-default opt-in extensions
    /// (empty/`nil` in the standard upstream Stage 1 chainload path).
    public static func buildLegacyM1N1BootObject(
      baseImage: Data,
      efiPartitionUUID: String?,
      nextObject: String?,
      extraVariables: [String] = [],
      dtbs: [Data] = [],
      uBoot: Data? = nil,
      requireStackbotTail: Bool = false
    ) throws -> Data {
      guard !baseImage.isEmpty else {
        throw BootAndRecoveryStagingError.invalidLegacyM1N1Input("base m1n1 image is empty")
      }
      if requireStackbotTail {
        guard baseImage.count >= stackbotTail.count,
          baseImage.suffix(stackbotTail.count) == stackbotTail
        else {
          throw BootAndRecoveryStagingError.missingStackbotTail
        }
      }

      var variables = [String]()
      var normalizedESP: String?
      if let efiPartitionUUID {
        let lower = efiPartitionUUID.lowercased()
        guard lower.range(of: canonicalLowercaseUUIDPattern, options: .regularExpression) != nil,
          lower != placeholderUUID
        else {
          throw BootAndRecoveryStagingError.invalidUUID(efiPartitionUUID)
        }
        normalizedESP = lower
        variables.append("chosen.asahi,efi-system-partition=\(lower)")
      }

      if let nextObject {
        guard let esp = normalizedESP else {
          throw BootAndRecoveryStagingError.invalidLegacyM1N1Input(
            "chainload nextObject requires an EFI partition UUID"
          )
        }
        try validateStage2Path(nextObject)
        variables.append("chainload=\(esp);\(nextObject)")
      }

      for variable in extraVariables {
        guard !variable.isEmpty,
          variable.utf8.allSatisfy({ $0 >= 0x20 && $0 < 0x7F })
        else {
          throw BootAndRecoveryStagingError.invalidLegacyM1N1Input(
            "m1n1 variable contains non-ASCII or control characters"
          )
        }
        variables.append(variable)
      }

      for (index, dtb) in dtbs.enumerated() {
        guard dtb.count >= fdtMinimumHeaderBytes,
          Array(dtb.prefix(fdtMagic.count)) == fdtMagic
        else {
          throw BootAndRecoveryStagingError.invalidLegacyM1N1Input(
            "DTB payload #\(index) lacks valid FDT magic"
          )
        }
      }

      if let uBoot, uBoot.isEmpty {
        throw BootAndRecoveryStagingError.invalidLegacyM1N1Input("u-boot payload is empty")
      }

      var output = Data(capacity: baseImage.count + 256)
      output.append(baseImage)
      for variable in variables {
        output.append(contentsOf: variable.utf8)
        output.append(0x0A)  // '\n'
      }
      output.append(contentsOf: [0x00, 0x00, 0x00, 0x00])
      for dtb in dtbs {
        output.append(dtb)
      }
      if let uBoot {
        output.append(uBoot)
      }
      return output
    }

    /// Extracts ASCII config variables appended after `STACKBOT` up to the
    /// first NUL byte (`.28/m1n1.py:13-22`).
    public static func extractLegacyM1N1Variables(from bootObject: Data) -> [String]? {
      guard let range = bootObject.range(of: stackbotTail) else { return nil }
      let tail = bootObject[range.upperBound...]
      let region = tail.prefix { $0 != 0 }
      guard region.count < tail.count, region.allSatisfy({ $0 < 0x80 }) else { return nil }
      return String(decoding: region, as: UTF8.self)
        .split(separator: "\n")
        .map(String.init)
        .filter { !$0.isEmpty }
    }

    // MARK: - Path 4: Confined Mach-O Stage 1 (Delegating to AuraStage1)

    /// Validates that `image` is a valid Mach-O Stage 1 fileset boot object
    /// whose `__TEXT_EXEC` Recovery can expand for the execute window (delegating
    /// directly to `RecoveryAccountCore.MachOBootObject`), and fills its single
    /// config block inside `__TEXT_EXEC` in place.
    public static func fillMachOStage1(
      image: Data,
      espUUID: String,
      stage2Path: String = AuraStage1Format.confinedStage2Path
    ) throws -> Data {
      let textExecRange = try validatedMachOTextExecRange(image)
      let filled = try fillStage1ConfigBlock(
        in: image,
        espUUID: espUUID,
        stage2Path: stage2Path,
        proxyWindowMs: 0,
        allowedRange: textExecRange
      )
      do {
        try MachOBootObject.check(filled)
        let parsed = try Stage1Configuration.read(filled)
        guard parsed.espUUID == espUUID, parsed.stage2Path == stage2Path else {
          throw BootAndRecoveryStagingError.invalidMachOStage1(
            "Mach-O Stage 1 config readback mismatch"
          )
        }
      } catch let error as BootAndRecoveryStagingError {
        throw error
      } catch {
        throw BootAndRecoveryStagingError.invalidMachOStage1(error.localizedDescription)
      }
      return filled
    }

    /// Pre-mutation dry-run check for a Mach-O Stage 1 image (`omarchy_asahi.py:848-857`).
    public static func validateMachOStage1(
      image: Data,
      stage2Path: String = AuraStage1Format.confinedStage2Path
    ) throws {
      _ = try fillMachOStage1(
        image: image,
        espUUID: placeholderUUID,
        stage2Path: stage2Path
      )
    }

    /// Retargets an already-filled Mach-O Stage 1 to a new Stage 2 path,
    /// enforcing `__TEXT_EXEC` config-block containment BEFORE and AFTER
    /// delegating to `RecoveryAccountCore.Stage1Configuration.retargeted`.
    public static func retargetMachOStage1(image: Data, stage2Path: String) throws -> Data {
      try validateStage2Path(stage2Path)
      let textExecRange = try validatedMachOTextExecRange(image)
      try requireSingleConfigBlock(in: image, inside: textExecRange)
      do {
        let retargeted = try Stage1Configuration.retargeted(image, stage2Path: stage2Path)
        let retargetedRange = try validatedMachOTextExecRange(retargeted)
        try requireSingleConfigBlock(in: retargeted, inside: retargetedRange)
        return retargeted
      } catch let error as BootAndRecoveryStagingError {
        throw error
      } catch {
        throw BootAndRecoveryStagingError.invalidMachOStage1(error.localizedDescription)
      }
    }

    // MARK: - Internal Config Block Helpers

    private static func validatedMachOTextExecRange(_ image: Data) throws -> Range<Int> {
      let expanded: ExpandedMachOBootObject
      do {
        try MachOBootObject.check(image)
        expanded = try MachOBootObject.expandExecuteWindow(image)
      } catch {
        throw BootAndRecoveryStagingError.invalidMachOStage1(error.localizedDescription)
      }
      let targetCodeSize = ExecuteWindow.codeSize()
      guard targetCodeSize >= expanded.padding else {
        throw BootAndRecoveryStagingError.invalidMachOStage1("invalid __TEXT_EXEC expansion")
      }
      let originalCodeSize = Int(targetCodeSize - expanded.padding)
      let end = expanded.head.count
      let start = end - originalCodeSize
      guard start >= 0, end <= image.count, start < end else {
        throw BootAndRecoveryStagingError.invalidMachOStage1("__TEXT_EXEC range out of bounds")
      }
      return start..<end
    }

    private static func requireSingleConfigBlock(
      in image: Data,
      inside allowedRange: Range<Int>
    ) throws {
      let normalized = Data(image)
      guard let firstRange = normalized.range(of: stage1Magic) else {
        throw BootAndRecoveryStagingError.invalidStage1ConfigBlock(
          "Aurora Stage 1 config block is missing"
        )
      }
      if normalized.range(of: stage1Magic, in: firstRange.upperBound..<normalized.endIndex) != nil {
        throw BootAndRecoveryStagingError.invalidStage1ConfigBlock(
          "Aurora Stage 1 config block must occur exactly once"
        )
      }
      let offset = firstRange.lowerBound
      guard offset >= allowedRange.lowerBound, offset + stage1BlockBytes <= allowedRange.upperBound
      else {
        throw BootAndRecoveryStagingError.invalidStage1ConfigBlock(
          "Aurora Stage 1 config block is outside allowed segment bounds"
        )
      }
    }

    private static func validateStage2Path(_ path: String) throws {
      guard !path.isEmpty else {
        throw BootAndRecoveryStagingError.invalidStage2Path(path)
      }
      guard path.utf8.allSatisfy({ $0 >= 0x20 && $0 < 0x7F && $0 != 0x3B && $0 != 0x5C }) else {
        throw BootAndRecoveryStagingError.invalidStage2Path(path)
      }
      let components = path.split(separator: "/", omittingEmptySubsequences: false)
      guard components.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }) else {
        throw BootAndRecoveryStagingError.invalidStage2Path(path)
      }
      guard (";" + path).utf8.count < 192 else {
        throw BootAndRecoveryStagingError.invalidStage2Path(path)
      }
    }

    private static func fillStage1ConfigBlock(
      in image: Data,
      espUUID: String,
      stage2Path: String,
      proxyWindowMs: UInt32,
      allowedRange: Range<Int>
    ) throws -> Data {
      guard espUUID.range(of: canonicalLowercaseUUIDPattern, options: .regularExpression) != nil
      else {
        throw BootAndRecoveryStagingError.invalidUUID(espUUID)
      }
      try validateStage2Path(stage2Path)
      guard proxyWindowMs <= maxProxyWindowMs else {
        throw BootAndRecoveryStagingError.invalidProxyWindow(proxyWindowMs)
      }

      let normalized = Data(image)
      try requireSingleConfigBlock(in: normalized, inside: allowedRange)
      let offset = normalized.range(of: stage1Magic)!.lowerBound

      let versionOffset = offset + stage1Magic.count
      let versionBytes = Array(normalized[versionOffset..<(versionOffset + 4)])
      let existingVersion =
        UInt32(versionBytes[0])
        | (UInt32(versionBytes[1]) << 8)
        | (UInt32(versionBytes[2]) << 16)
        | (UInt32(versionBytes[3]) << 24)
      guard existingVersion == 1 else {
        throw BootAndRecoveryStagingError.invalidStage1ConfigBlock(
          "unsupported Aurora Stage 1 config version \(existingVersion)"
        )
      }

      var body = Data(capacity: stage1BodyBytes)
      var versionLE = UInt32(1).littleEndian
      var windowLE = proxyWindowMs.littleEndian
      withUnsafeBytes(of: &versionLE) { body.append(contentsOf: $0) }
      withUnsafeBytes(of: &windowLE) { body.append(contentsOf: $0) }

      let uuidBytes = Array(espUUID.utf8)
      body.append(contentsOf: uuidBytes)
      body.append(contentsOf: [UInt8](repeating: 0, count: 40 - uuidBytes.count))

      let pathBytes = Array((";" + stage2Path).utf8)
      body.append(contentsOf: pathBytes)
      body.append(contentsOf: [UInt8](repeating: 0, count: 192 - pathBytes.count))

      var crcLE = StreamingCRC32.checksum(body).littleEndian
      var block = Data(capacity: stage1BlockBytes)
      block.append(stage1Magic)
      block.append(body)
      withUnsafeBytes(of: &crcLE) { block.append(contentsOf: $0) }

      var result = normalized
      result.replaceSubrange(offset..<(offset + stage1BlockBytes), with: block)
      return result
    }
  }

  // MARK: - Per-Board ESP Layout (Fixing #288)

  /// Computes and applies the exact per-board ESP file layout from an OS
  /// payload's `esp/` members, ensuring ONLY the board's required Stage 1 and
  /// Stage 2 boot payloads remain on the ESP (explicitly fixing #288 so
  /// `stage1-j700.bin` and other foreign board Stage 1/Stage 2 binaries — even
  /// pre-existing or case-varied on FAT32 — are NEVER left on M1/M2/unrelated ESPs).
  public enum ESPBoardLayout {
    private static let confinedStage2MemberPattern =
      #"\Aesp/m1n1/boot-ctxr(?:-[jk][0-9]+[a-z]*)?\.bin\z"#
    private static let boardStage1MemberPattern =
      #"\Aesp/aurora/stage1-[a-z0-9-]+\.bin\z"#
    private static let staleAuroraStage1NamePattern =
      #"\Astage1(?:-[a-z0-9-]+)?\.(?:bin|macho)\z"#
    private static let staleM1N1Stage2NamePattern =
      #"\Aboot-(?:j700|ctxr(?:-[jk][0-9]+[a-z]*)?)\.bin\z"#

    /// Returns a map from payload member (`"esp/..."`) to destination ESP
    /// relative path (`"..."`); omitted members are excluded/deleted from the ESP.
    public static func plan(
      deviceClass: String,
      osFirmware: String? = nil,
      members: [String],
      strategy: Stage1BootStrategy
    ) throws -> [String: String] {
      let prefix = Stage1BootObjectBuilder.espSourcePrefix + "/"
      var uniqueMembers = Set<String>()
      var uniqueLowercased = Set<String>()
      for member in members {
        guard member.hasPrefix(prefix),
          uniqueMembers.insert(member).inserted,
          uniqueLowercased.insert(member.lowercased()).inserted
        else {
          throw BootAndRecoveryStagingError.invalidESPMemberPath(member)
        }
        let relative = String(member.dropFirst(prefix.count))
        let components = relative.split(separator: "/", omittingEmptySubsequences: false)
        guard !relative.isEmpty,
          !relative.contains("\\"),
          !relative.contains("\0"),
          components.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." })
        else {
          throw BootAndRecoveryStagingError.invalidESPMemberPath(member)
        }
      }

      let isCommon = strategy.isCommonAuroraRaw
      let confined = strategy.confinedSelection
      let selectedBoardStage1 = strategy.boardAuroraSpec

      let isStandardMachO: Bool
      if case .standardMachO = strategy {
        isStandardMachO = true
      } else {
        isStandardMachO = false
      }
      if isCommon || isStandardMachO {
        guard uniqueMembers.contains(Stage1BootObjectBuilder.standardStage2Member) else {
          throw BootAndRecoveryStagingError.missingRequiredESPMember(
            Stage1BootObjectBuilder.standardStage2Member
          )
        }
      }

      let ownStage2: String?
      if isCommon || confined != nil
        || uniqueMembers.contains(Stage1BootObjectBuilder.machoStage1Member)
      {
        ownStage2 = nil
      } else {
        ownStage2 = Stage1BootObjectBuilder.preMachOStage2Table[deviceClass]
      }
      if let ownStage2, !uniqueMembers.contains(ownStage2) {
        throw BootAndRecoveryStagingError.missingRequiredESPMember(ownStage2)
      }

      let knownBoardStage1Members = Set(
        (Stage1BootObjectBuilder.boardStage1Table.values.map(\.member)
          + Stage1BootObjectBuilder.preMachOStage1Table.values.map(\.member))
          .map { $0.lowercased() }
      )
      let preMachOStage2Members = Set(
        Stage1BootObjectBuilder.preMachOStage2Table.values.map { $0.lowercased() }
      )

      var layout = [String: String]()
      for member in uniqueMembers.sorted() {
        let relative = String(member.dropFirst(prefix.count))
        let lowerMember = member.lowercased()

        if let ownStage2, lowerMember == ownStage2.lowercased() {
          layout[member] = AuraStage1Format.standardStage2Path
          continue
        }
        if let confined, lowerMember == confined.stage2Member.lowercased() {
          layout[member] = AuraStage1Format.confinedStage2Path
          continue
        }
        if lowerMember == Stage1BootObjectBuilder.machoStage1Member.lowercased() {
          continue
        }
        if lowerMember.range(of: confinedStage2MemberPattern, options: .regularExpression) != nil {
          continue
        }
        if lowerMember == Stage1BootObjectBuilder.commonStage1Member.lowercased() {
          if isCommon {
            layout[member] = relative
          }
          continue
        }
        if knownBoardStage1Members.contains(lowerMember)
          || lowerMember.range(of: boardStage1MemberPattern, options: .regularExpression) != nil
        {
          if let selected = selectedBoardStage1, lowerMember == selected.member.lowercased() {
            if let osFirmware, let required = selected.osFirmware, required != osFirmware {
              continue
            }
            layout[member] = relative
          }
          continue
        }
        if preMachOStage2Members.contains(lowerMember) {
          continue
        }
        if ownStage2 != nil,
          lowerMember == Stage1BootObjectBuilder.standardStage2Member.lowercased()
        {
          continue
        }

        layout[member] = relative
      }
      return layout
    }

    /// Applies `layout` onto an extracted ESP root directory: renames remapped
    /// board Stage 2 files, deletes all unselected payload members AND scans
    /// `aurora/` and `m1n1/` case-insensitively to remove any pre-existing stale
    /// foreign `stage1*.bin` / `stage1.macho` / `boot-*.bin` files (never
    /// following symlinks), prunes an empty `aurora/` directory, and strips
    /// genuine AppleDouble `._*` sidecars.
    public static func apply(
      layout: [String: String],
      allPayloadMembers: [String],
      to espRoot: URL
    ) throws {
      var rootStat = stat()
      guard lstat(espRoot.path, &rootStat) == 0,
        (rootStat.st_mode & S_IFMT) == S_IFDIR
      else {
        throw BootAndRecoveryStagingError.unsafeESPPath(espRoot.path)
      }

      let prefix = Stage1BootObjectBuilder.espSourcePrefix + "/"
      let installedTargetsLower = Set(layout.values.map { $0.lowercased() })
      let fm = FileManager.default

      for member in Set(allPayloadMembers).sorted() {
        guard member.hasPrefix(prefix) else {
          throw BootAndRecoveryStagingError.invalidESPMemberPath(member)
        }
        let copied = String(member.dropFirst(prefix.count))
        let target = layout[member]
        if target == copied { continue }

        let copiedURL = try safeChildURL(relative: copied, under: espRoot)
        if let target {
          var sourceStat = stat()
          guard lstat(copiedURL.path, &sourceStat) == 0,
            (sourceStat.st_mode & S_IFMT) == S_IFREG
          else {
            throw BootAndRecoveryStagingError.unsafeESPPath(copiedURL.path)
          }
          let targetURL = try safeChildURL(relative: target, under: espRoot)
          try fm.createDirectory(
            at: targetURL.deletingLastPathComponent(),
            withIntermediateDirectories: true
          )
          guard rename(copiedURL.path, targetURL.path) == 0 else {
            throw BootAndRecoveryStagingError.unsafeESPPath(targetURL.path)
          }
        } else if !installedTargetsLower.contains(copied.lowercased()) {
          var status = stat()
          if lstat(copiedURL.path, &status) == 0 {
            guard (status.st_mode & S_IFMT) == S_IFREG else {
              throw BootAndRecoveryStagingError.unsafeESPPath(copiedURL.path)
            }
            guard unlink(copiedURL.path) == 0 else {
              throw BootAndRecoveryStagingError.unsafeESPPath(copiedURL.path)
            }
          }
        }
      }

      // Case-insensitive sweep of aurora/ and m1n1/ for stale foreign boot
      // artifacts already sitting on the ESP outside `allPayloadMembers`.
      try sweepStaleBootFiles(
        inSubdirectory: "aurora",
        pattern: staleAuroraStage1NamePattern,
        under: espRoot,
        rootDevice: rootStat.st_dev,
        allowedTargetsLower: installedTargetsLower
      )
      try sweepStaleBootFiles(
        inSubdirectory: "m1n1",
        pattern: staleM1N1Stage2NamePattern,
        under: espRoot,
        rootDevice: rootStat.st_dev,
        allowedTargetsLower: installedTargetsLower
      )

      // Prune empty `aurora` directory when all board Stage 1 files were removed.
      let auroraDir = espRoot.appendingPathComponent("aurora", isDirectory: true)
      var auroraStat = stat()
      if lstat(auroraDir.path, &auroraStat) == 0,
        (auroraStat.st_mode & S_IFMT) == S_IFDIR,
        let entries = try? fm.contentsOfDirectory(atPath: auroraDir.path),
        entries.isEmpty
      {
        _ = rmdir(auroraDir.path)
      }

      try RecoveryBundleInventory.removeAppleDoubleSidecars(under: espRoot)
    }

    private static func sweepStaleBootFiles(
      inSubdirectory subdirectory: String,
      pattern: String,
      under espRoot: URL,
      rootDevice: dev_t,
      allowedTargetsLower: Set<String>
    ) throws {
      let rootFD = Darwin.open(
        espRoot.path,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard rootFD >= 0 else {
        throw BootAndRecoveryStagingError.unsafeESPPath(espRoot.path)
      }
      defer { Darwin.close(rootFD) }

      // Locate matching directory case-insensitively on FAT32/APFS.
      guard let dir = fdopendir(dup(rootFD)) else {
        throw BootAndRecoveryStagingError.unsafeESPPath(espRoot.path)
      }
      var matchedDirName: String?
      while true {
        errno = 0
        guard let entry = readdir(dir) else {
          if errno != 0 {
            closedir(dir)
            throw BootAndRecoveryStagingError.unsafeESPPath(espRoot.path)
          }
          break
        }
        guard let name = RecoveryBundleInventory.strictEntryName(from: entry.pointee) else {
          closedir(dir)
          throw BootAndRecoveryStagingError.unsafeESPPath(espRoot.path)
        }
        if name.lowercased() == subdirectory.lowercased() {
          matchedDirName = name
          break
        }
      }
      closedir(dir)

      guard let actualSubdir = matchedDirName else { return }
      let subFD = openat(
        rootFD,
        actualSubdir,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard subFD >= 0 else {
        if errno == ENOENT { return }
        throw BootAndRecoveryStagingError.unsafeESPPath(actualSubdir)
      }
      var subStat = stat()
      guard fstat(subFD, &subStat) == 0,
        (subStat.st_mode & S_IFMT) == S_IFDIR,
        subStat.st_dev == rootDevice
      else {
        Darwin.close(subFD)
        throw BootAndRecoveryStagingError.unsafeESPPath(actualSubdir)
      }
      guard let subStream = fdopendir(subFD) else {
        Darwin.close(subFD)
        throw BootAndRecoveryStagingError.unsafeESPPath(actualSubdir)
      }
      defer { closedir(subStream) }

      var entries = [String]()
      while true {
        errno = 0
        guard let entry = readdir(subStream) else {
          if errno != 0 {
            throw BootAndRecoveryStagingError.unsafeESPPath(actualSubdir)
          }
          break
        }
        guard let name = RecoveryBundleInventory.strictEntryName(from: entry.pointee) else {
          throw BootAndRecoveryStagingError.unsafeESPPath(actualSubdir)
        }
        if name == "." || name == ".." { continue }
        entries.append(name)
      }

      for name in entries.sorted(by: { $0.utf8.lexicographicallyPrecedes($1.utf8) }) {
        let lowerName = name.lowercased()
        guard lowerName.range(of: pattern, options: .regularExpression) != nil else { continue }
        let normalizedRelative = "\(subdirectory.lowercased())/\(lowerName)"
        guard !allowedTargetsLower.contains(normalizedRelative) else { continue }

        var itemStat = stat()
        guard fstatat(dirfd(subStream), name, &itemStat, AT_SYMLINK_NOFOLLOW) == 0 else {
          if errno == ENOENT { continue }
          throw BootAndRecoveryStagingError.unsafeESPPath("\(actualSubdir)/\(name)")
        }
        guard (itemStat.st_mode & S_IFMT) == S_IFREG, itemStat.st_dev == rootDevice else {
          throw BootAndRecoveryStagingError.unsafeESPPath("\(actualSubdir)/\(name)")
        }
        guard unlinkat(dirfd(subStream), name, 0) == 0 else {
          throw BootAndRecoveryStagingError.unsafeESPPath("\(actualSubdir)/\(name)")
        }
      }
    }

    private static func safeChildURL(relative: String, under root: URL) throws -> URL {
      let components = relative.split(separator: "/", omittingEmptySubsequences: false)
      guard !relative.isEmpty,
        components.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." && !$0.contains("\0") })
      else {
        throw BootAndRecoveryStagingError.unsafeESPPath(relative)
      }
      var current = root
      for (index, component) in components.enumerated() {
        current.appendPathComponent(String(component))
        var status = stat()
        if lstat(current.path, &status) == 0 {
          if (status.st_mode & S_IFMT) == S_IFLNK {
            throw BootAndRecoveryStagingError.unsafeESPPath(current.path)
          }
          if index < components.count - 1, (status.st_mode & S_IFMT) != S_IFDIR {
            throw BootAndRecoveryStagingError.unsafeESPPath(current.path)
          }
        }
      }
      return current
    }
  }

  // MARK: - Live Target Verification & Fresh Single-Pass Recovery Staging

  /// Source owner bootstrap record embedded in `install-config.json` (matching
  /// `omarchy_recovery.source_bootstrap`).
  public struct RecoverySourceBootstrap: Codable, Equatable, Sendable {
    public let mode: String
    public let sourceSystemUUID: String
    public let sourceGroupUUID: String
    public let ownerUUIDs: [String]

    public init(
      mode: String = "source-volume-owner",
      sourceSystemUUID: String,
      sourceGroupUUID: String,
      ownerUUIDs: [String]
    ) {
      self.mode = mode
      self.sourceSystemUUID = sourceSystemUUID.uppercased()
      self.sourceGroupUUID = sourceGroupUUID.uppercased()
      self.ownerUUIDs = ownerUUIDs.map { $0.uppercased() }
    }
  }

  /// Target-bound `Aurora/Recovery/InstallData/install-config.json` (schema 2).
  public struct RecoveryInstallConfiguration: Codable, Equatable, Sendable {
    public let schema: Int
    public let volumeName: String
    public let systemUUID: String
    public let groupUUID: String
    public let prebootUUID: String
    public let espUUID: String
    public let bootMode: RecoveryBootMode
    public let stage2Path: String
    public let bootstrap: RecoverySourceBootstrap?
    /// Strictly derived from `CompiledHardwareCapabilityCeiling.allowsCustomBootArguments(for:)`,
    /// never from remote catalog data.
    public let allowCustomBootArguments: Bool

    public init(
      target: RecoveryAccountTarget,
      espUUID: String,
      bootMode: RecoveryBootMode,
      deviceIdentifier: String,
      bootstrap: RecoverySourceBootstrap? = nil
    ) throws {
      try target.validate()
      guard let canonicalESP = NativeRawPartitionWriter.canonicalUUID(espUUID, uppercase: true)
      else {
        throw BootAndRecoveryStagingError.invalidUUID(espUUID)
      }
      if let bootstrap {
        guard bootstrap.mode == "source-volume-owner",
          !bootstrap.ownerUUIDs.isEmpty, bootstrap.ownerUUIDs.count <= 32,
          Set(bootstrap.ownerUUIDs).count == bootstrap.ownerUUIDs.count,
          NativeRawPartitionWriter.canonicalUUID(bootstrap.sourceSystemUUID, uppercase: true)
            == bootstrap.sourceSystemUUID,
          NativeRawPartitionWriter.canonicalUUID(bootstrap.sourceGroupUUID, uppercase: true)
            == bootstrap.sourceGroupUUID,
          bootstrap.sourceSystemUUID != target.systemUUID,
          bootstrap.sourceGroupUUID != target.groupUUID,
          bootstrap.ownerUUIDs.allSatisfy({
            NativeRawPartitionWriter.canonicalUUID($0, uppercase: true) == $0
          })
        else {
          throw BootAndRecoveryStagingError.liveTargetVerificationFailed(
            "invalid source owner bootstrap binding"
          )
        }
      }
      self.schema = 2
      self.volumeName = target.volumeName
      self.systemUUID = target.systemUUID
      self.groupUUID = target.groupUUID
      self.prebootUUID = target.prebootUUID
      self.espUUID = canonicalESP
      self.bootMode = bootMode
      self.stage2Path = bootMode.stage2ESPPath
      self.bootstrap = bootstrap
      self.allowCustomBootArguments = CompiledHardwareCapabilityCeiling.allowsCustomBootArguments(
        for: deviceIdentifier
      )
    }

    public func encode(to encoder: Encoder) throws {
      var container = encoder.container(keyedBy: CodingKeys.self)
      try container.encode(schema, forKey: .schema)
      try container.encode(volumeName, forKey: .volumeName)
      try container.encode(systemUUID, forKey: .systemUUID)
      try container.encode(groupUUID, forKey: .groupUUID)
      try container.encode(prebootUUID, forKey: .prebootUUID)
      try container.encode(espUUID, forKey: .espUUID)
      try container.encode(bootMode, forKey: .bootMode)
      try container.encode(stage2Path, forKey: .stage2Path)
      if let bootstrap {
        try container.encode(bootstrap, forKey: .bootstrap)
      } else {
        try container.encodeNil(forKey: .bootstrap)
      }
      try container.encode(allowCustomBootArguments, forKey: .allowCustomBootArguments)
    }

    private enum CodingKeys: String, CodingKey {
      case schema
      case volumeName
      case systemUUID
      case groupUUID
      case prebootUUID
      case espUUID
      case bootMode
      case stage2Path
      case bootstrap
      case allowCustomBootArguments
    }
  }

  /// Helper-verified host, volume, signing-identity, and bootstrap context
  /// returned by `LiveRecoveryStagingVerifying` before fresh Recovery staging
  /// trusts any mount path, boot mode, signing requirement, or device identity
  /// (`omarchy_recovery.py:215-271`).
  public struct VerifiedFreshRecoveryContext: Equatable, Sendable {
    public let deviceIdentifier: String
    public let chipID: UInt64
    public let verifiedTarget: RecoveryAccountTarget
    public let verifiedESPUUID: String
    public let verifiedBootstrap: RecoverySourceBootstrap
    public let verifiedSigningRequirement: String
    public let expectedJournalOwner: uid_t

    public init(
      deviceIdentifier: String,
      chipID: UInt64,
      verifiedTarget: RecoveryAccountTarget,
      verifiedESPUUID: String,
      verifiedBootstrap: RecoverySourceBootstrap,
      verifiedSigningRequirement: String,
      expectedJournalOwner: uid_t = 0
    ) {
      self.deviceIdentifier = deviceIdentifier
      self.chipID = chipID
      self.verifiedTarget = verifiedTarget
      self.verifiedESPUUID = verifiedESPUUID
      self.verifiedBootstrap = verifiedBootstrap
      self.verifiedSigningRequirement = verifiedSigningRequirement
      self.expectedJournalOwner = expectedJournalOwner
    }
  }

  /// Verifies host firmware identity, helper-derived signing identity, target
  /// stub/Preboot/ESP APFS container & mount identities, and independently
  /// derived live source-owner bootstrap before fresh Recovery staging.
  public protocol LiveRecoveryStagingVerifying: Sendable {
    func verify(request: FreshRecoveryStagingRequest) throws -> VerifiedFreshRecoveryContext
  }

  /// Live helper verifier checking `RecoveryTemplateIdentity`,
  /// `IOKitHostFirmwareReader`, `diskutil info`, `diskutil apfs list -plist`
  /// (proving target System & Preboot belong to the same APFS container with
  /// `Preboot` role), and independent `LiveSourceOwnerBootstrapReader`
  /// derivation (`omarchy_recovery.py:215-277`).
  public struct HelperLiveRecoveryStagingVerifier: LiveRecoveryStagingVerifying {
    private let hostReader: any HostFirmwareReading
    private let diskInfo: @Sendable (String) throws -> [String: Any]
    private let apfsList: @Sendable () throws -> [String: Any]
    private let expectedSigningRequirementProvider: @Sendable () -> String?
    private let sourceBootstrapDeriver:
      @Sendable (RecoveryAccountTarget) throws -> RecoverySourceBootstrap?
    private let expectedJournalOwner: uid_t

    public init(
      hostReader: any HostFirmwareReading = IOKitHostFirmwareReader(),
      diskInfo: (@Sendable (String) throws -> [String: Any])? = nil,
      apfsList: (@Sendable () throws -> [String: Any])? = nil,
      expectedSigningRequirementProvider: (@Sendable () -> String?)? = nil,
      sourceBootstrapDeriver:
        (@Sendable (RecoveryAccountTarget) throws -> RecoverySourceBootstrap?)? = nil,
      expectedJournalOwner: uid_t = 0
    ) {
      self.hostReader = hostReader
      self.diskInfo = diskInfo ?? { try AccountNativeCommand.disk($0) }
      self.apfsList = apfsList ?? Self.liveAPFSList
      self.expectedSigningRequirementProvider =
        expectedSigningRequirementProvider
        ?? {
          RecoveryTemplateIdentity.requirement(environment: ProcessInfo.processInfo.environment)
        }
      self.sourceBootstrapDeriver = sourceBootstrapDeriver ?? Self.liveDeriveSourceBootstrap
      self.expectedJournalOwner = expectedJournalOwner
    }

    public func verify(request: FreshRecoveryStagingRequest) throws -> VerifiedFreshRecoveryContext
    {
      try request.target.validate()
      guard
        let canonicalESP = NativeRawPartitionWriter.canonicalUUID(
          request.espUUID, uppercase: true)
      else {
        throw BootAndRecoveryStagingError.invalidUUID(request.espUUID)
      }

      // 1. Independently derive the helper's own Recovery template signing
      //    requirement and refuse any caller requirement that differs.
      guard let helperRequirement = expectedSigningRequirementProvider(),
        HelperCodeSigningIdentity.isAcceptedRecoveryRequirement(helperRequirement),
        request.signingRequirement == helperRequirement
      else {
        throw BootAndRecoveryStagingError.invalidSigningRequirement(request.signingRequirement)
      }

      // 2. Independently read host hardware identity and enforce chip boot mode.
      let host: HostFirmwareProfile
      let hostDeviceID: String
      do {
        host = try hostReader.read()
        hostDeviceID = try host.normalizedDeviceIdentifier()
      } catch {
        throw BootAndRecoveryStagingError.liveTargetVerificationFailed(
          "unable to read live host firmware identity: \(error)"
        )
      }
      guard hostDeviceID == request.deviceIdentifier else {
        throw BootAndRecoveryStagingError.liveTargetVerificationFailed(
          "device identifier mismatch: host=\(hostDeviceID), request=\(request.deviceIdentifier)"
        )
      }
      let chipID = UInt64(host.chipID)
      guard request.bootMode.isCompatible(withChipID: chipID, deviceIdentifier: hostDeviceID) else {
        throw BootAndRecoveryStagingError.liveTargetVerificationFailed(
          "Recovery boot mode \(request.bootMode.rawValue) is incompatible with \(hostDeviceID)"
        )
      }

      // 3. Verify live System, Preboot, and ESP mounts + same APFS container
      //    membership and explicit Preboot role via diskutil apfs list.
      let systemInfo = try diskInfo(request.systemVolumeURL.path)
      let prebootInfo = try diskInfo(request.target.prebootUUID)
      let espInfo = try diskInfo(request.espMountURL.path)

      guard
        (systemInfo["VolumeUUID"] as? String)?.uppercased() == request.target.systemUUID,
        (systemInfo["APFSVolumeGroupID"] as? String)?.uppercased() == request.target.groupUUID,
        (systemInfo["VolumeName"] as? String) == request.target.volumeName,
        (systemInfo["MountPoint"] as? String) == request.systemVolumeURL.path,
        (prebootInfo["VolumeUUID"] as? String)?.uppercased() == request.target.prebootUUID,
        (espInfo["DiskUUID"] as? String)?.uppercased() == canonicalESP,
        (espInfo["Content"] as? String) == "EFI",
        (espInfo["MountPoint"] as? String) == request.espMountURL.path
      else {
        throw BootAndRecoveryStagingError.liveTargetVerificationFailed(
          "native Recovery target volume identities changed"
        )
      }

      try verifyTargetAPFSContainerMembership(
        target: request.target,
        systemInfo: systemInfo,
        prebootInfo: prebootInfo
      )

      // 4. Independently derive a mandatory non-nil live source-owner bootstrap
      //    (fresh stub Recovery has no target volume owner yet, so publishing
      //    `"bootstrap": null` would strand Recovery with RecoveryOwner.noOwner).
      //    If the caller also supplied `request.bootstrap`, require exact match.
      let derivedBootstrap: RecoverySourceBootstrap
      do {
        guard let resolved = try sourceBootstrapDeriver(request.target),
          !resolved.ownerUUIDs.isEmpty
        else {
          throw BootAndRecoveryStagingError.liveTargetVerificationFailed(
            "fresh Recovery staging requires a verified source volume owner bootstrap"
          )
        }
        derivedBootstrap = resolved
      } catch let error as BootAndRecoveryStagingError {
        throw error
      } catch {
        throw BootAndRecoveryStagingError.liveTargetVerificationFailed(
          "unable to verify live source owner bootstrap: \(error)"
        )
      }
      if let requestedBootstrap = request.bootstrap, derivedBootstrap != requestedBootstrap {
        throw BootAndRecoveryStagingError.liveTargetVerificationFailed(
          "source owner bootstrap disagrees with live verified owner"
        )
      }

      return VerifiedFreshRecoveryContext(
        deviceIdentifier: hostDeviceID,
        chipID: chipID,
        verifiedTarget: request.target,
        verifiedESPUUID: canonicalESP,
        verifiedBootstrap: derivedBootstrap,
        verifiedSigningRequirement: helperRequirement,
        expectedJournalOwner: expectedJournalOwner
      )
    }

    private func verifyTargetAPFSContainerMembership(
      target: RecoveryAccountTarget,
      systemInfo: [String: Any],
      prebootInfo: [String: Any]
    ) throws {
      let listing = try apfsList()
      guard let containers = listing["Containers"] as? [[String: Any]] else {
        throw BootAndRecoveryStagingError.liveTargetVerificationFailed(
          "diskutil apfs list missing Containers"
        )
      }
      let matchingContainers = containers.filter { container in
        let volumes = (container["Volumes"] as? [[String: Any]]) ?? []
        return volumes.contains { volume in
          (volume["APFSVolumeUUID"] as? String)?.uppercased() == target.systemUUID
        }
      }
      guard matchingContainers.count == 1, let targetContainer = matchingContainers.first else {
        throw BootAndRecoveryStagingError.liveTargetVerificationFailed(
          "target System volume not found uniquely in live APFS container list"
        )
      }
      let containerRef = targetContainer["ContainerReference"] as? String
      if let sysRef = systemInfo["APFSContainerReference"] as? String,
        let containerRef, sysRef != containerRef
      {
        throw BootAndRecoveryStagingError.liveTargetVerificationFailed(
          "target System container reference mismatch"
        )
      }
      if let preRef = prebootInfo["APFSContainerReference"] as? String,
        let containerRef, preRef != containerRef
      {
        throw BootAndRecoveryStagingError.liveTargetVerificationFailed(
          "target Preboot belongs to a different APFS container"
        )
      }

      let volumes = (targetContainer["Volumes"] as? [[String: Any]]) ?? []
      let matchingPreboots = volumes.filter { volume in
        let roles = (volume["Roles"] as? [String]) ?? []
        return roles.contains("Preboot")
          && (volume["APFSVolumeUUID"] as? String)?.uppercased() == target.prebootUUID
      }
      guard matchingPreboots.count == 1 else {
        throw BootAndRecoveryStagingError.liveTargetVerificationFailed(
          "target Preboot volume missing Preboot role in target APFS container"
        )
      }
      // If Data volume appears in APFS list, it must reside in the same container.
      let foreignData = containers.contains { container in
        guard (container["ContainerReference"] as? String) != containerRef else { return false }
        let otherVolumes = (container["Volumes"] as? [[String: Any]]) ?? []
        return otherVolumes.contains { volume in
          (volume["APFSVolumeUUID"] as? String)?.uppercased() == target.dataUUID
        }
      }
      guard !foreignData else {
        throw BootAndRecoveryStagingError.liveTargetVerificationFailed(
          "target Data volume belongs to a different APFS container"
        )
      }
    }

    private static func liveAPFSList() throws -> [String: Any] {
      let bytes = try AccountNativeCommand.checked(
        "/usr/sbin/diskutil", ["apfs", "list", "-plist"])
      guard
        let plist = try PropertyListSerialization.propertyList(from: bytes, format: nil)
          as? [String: Any]
      else {
        throw BootAndRecoveryStagingError.liveTargetVerificationFailed(
          "invalid diskutil apfs list plist"
        )
      }
      return plist
    }

    public static func deriveLiveSourceBootstrap(
      username: String,
      targetGroupUUID: String
    ) throws -> RecoverySourceBootstrap {
      guard !username.isEmpty else {
        throw BootAndRecoveryStagingError.liveTargetVerificationFailed(
          "authorized bootstrap owner is unavailable"
        )
      }
      let reader = LiveSourceOwnerBootstrapReader()
      let context = try reader.resolveLiveSourceContext(targetGroupUUID: targetGroupUUID)
      guard let sourceSystemUUID = UUID(uuidString: context.sourceSystemUUID),
        let sourceGroupUUID = UUID(uuidString: context.sourceGroupUUID)
      else {
        throw BootAndRecoveryStagingError.liveTargetVerificationFailed(
          "invalid live source volume UUIDs"
        )
      }
      let listUsersPlist = try reader.readListUsersPlist(volumeUUID: sourceSystemUUID)
      let adminPlist = try reader.readPrebootAdminRecoveryInfoPlist(
        prebootMountPath: context.sourcePrebootMountPath,
        sourceGroupUUID: sourceGroupUUID
      )
      let record = try APFSVolumeOwnershipResolver.resolveAuthorizedBootstrapOwner(
        username: username,
        context: context,
        prebootAdminPlist: adminPlist,
        listUsersPlist: listUsersPlist
      )
      return RecoverySourceBootstrap(
        sourceSystemUUID: record.sourceSystemUUID,
        sourceGroupUUID: record.sourceGroupUUID,
        ownerUUIDs: record.ownerUUIDs
      )
    }

    private static func liveDeriveSourceBootstrap(
      for target: RecoveryAccountTarget
    ) throws -> RecoverySourceBootstrap? {
      guard let username = ProcessInfo.processInfo.environment["OMARCHY_MACHINE_OWNER"],
        !username.isEmpty
      else {
        throw BootAndRecoveryStagingError.liveTargetVerificationFailed(
          "authorized bootstrap owner is unavailable"
        )
      }
      return try deriveLiveSourceBootstrap(
        username: username,
        targetGroupUUID: target.groupUUID
      )
    }
  }

  /// Request to stage the native Recovery app, external `InstallData`, legacy
  /// launcher, `.IAPhysicalMedia`, and `/setup` in a single verified pass.
  public struct FreshRecoveryStagingRequest: Sendable {
    public let target: RecoveryAccountTarget
    public let espUUID: String
    public let deviceIdentifier: String
    public let bootMode: RecoveryBootMode
    public let systemVolumeURL: URL
    public let espMountURL: URL
    public let bootObjectURL: URL
    public let templateAppURL: URL
    public let templateManifestURL: URL?
    public let signingRequirement: String
    public let bootstrap: RecoverySourceBootstrap?
    /// Walk options enforced on the staged recovery app bundle inside the
    /// target stub volume (defaults to `requiredOwner: 0` on live helper paths;
    /// override in unprivileged tests).
    public let walkOptions: RecoveryBundleInventory.WalkOptions

    public init(
      target: RecoveryAccountTarget,
      espUUID: String,
      deviceIdentifier: String,
      bootMode: RecoveryBootMode,
      systemVolumeURL: URL,
      espMountURL: URL,
      bootObjectURL: URL,
      templateAppURL: URL,
      templateManifestURL: URL? = nil,
      signingRequirement: String,
      bootstrap: RecoverySourceBootstrap? = nil,
      walkOptions: RecoveryBundleInventory.WalkOptions = .init(requiredOwner: 0)
    ) {
      self.target = target
      self.espUUID = espUUID
      self.deviceIdentifier = deviceIdentifier
      self.bootMode = bootMode
      self.systemVolumeURL = systemVolumeURL
      self.espMountURL = espMountURL
      self.bootObjectURL = bootObjectURL
      self.templateAppURL = templateAppURL
      self.templateManifestURL = templateManifestURL
      self.signingRequirement = signingRequirement
      self.bootstrap = bootstrap
      self.walkOptions = walkOptions
    }
  }

  /// Verified outputs produced by `BootAndRecoveryStager.stageFreshRecovery`.
  public struct FreshRecoveryStagingResult: Equatable, Sendable {
    public let inventory: RecoveryBundleInventory
    public let configuration: RecoveryInstallConfiguration
    public let stage1SHA256: SHA256Digest
    public let stage2SHA256: SHA256Digest
  }

  /// Coordinates all 4 Stage 1 boot-object paths, per-board ESP layout,
  /// target-bound in-session `omarchy/install.conf` staging, and single-pass
  /// fresh Recovery staging (exact `omarchy_recovery.py` crash-resumable
  /// publication journal, non-destructive resume, helper-enforced signing
  /// identity, live host/target verification, and compiled capability ceilings).
  public final class BootAndRecoveryStager: @unchecked Sendable {
    public static let requiredVendorFirmware = [
      "vendorfw/firmware.tar",
      "vendorfw/firmware.cpio",
      "vendorfw/manifest.txt",
    ]
    public static let optionalVendorFirmware = "vendorfw/u-boot/asmedia/asm2214a-apple.bin"
    public static let maxPublicationJournalBytes = 128 << 10
    public static let maxLegacyStep2Bytes = 64 << 10
    public static let maxLaunchMarkerBytes = 16 << 10

    private let installConfWriter: InSessionInstallConfWriter?
    private let signatureVerifier: any BundleCodeSigningVerifying
    private let targetVerifier: any LiveRecoveryStagingVerifying

    public init(
      installConfWriter: InSessionInstallConfWriter? = nil,
      signatureVerifier: any BundleCodeSigningVerifying = LiveCodesignBundleVerifier(),
      targetVerifier: any LiveRecoveryStagingVerifying = HelperLiveRecoveryStagingVerifier()
    ) {
      self.installConfWriter = installConfWriter
      self.signatureVerifier = signatureVerifier
      self.targetVerifier = targetVerifier
    }

    /// Writes `omarchy/install.conf` directly into the currently mounted ESP
    /// bound to the approved completed installation extent.
    public func stageInstallConf(
      _ conf: InstallConf,
      storeIdentifier: String,
      offsetBytes: UInt64,
      lengthBytes: UInt64,
      mountedAt espRoot: URL,
      operation: EngineHandoffOperation = .install,
      nextAction: InstallerNextAction = .enterRecovery,
      retryAuthorization: InSessionInstallConfRetryAuthorization? = nil
    ) throws -> InstallConfHandoff {
      guard let installConfWriter else {
        throw BootAndRecoveryStagingError.installConfFailed(.targetMismatch)
      }
      do {
        return try installConfWriter.write(
          conf,
          storeIdentifier: storeIdentifier,
          offsetBytes: offsetBytes,
          lengthBytes: lengthBytes,
          mountedAt: espRoot,
          operation: operation,
          nextAction: nextAction,
          retryAuthorization: retryAuthorization
        )
      } catch let error as InSessionInstallConfError {
        throw BootAndRecoveryStagingError.installConfFailed(error)
      }
    }

    /// Stages the native Recovery app + external `Aurora/Recovery/InstallData`
    /// + `.IAPhysicalMedia` + relative `step2.sh` + `/setup` launcher in one
    /// verified pass matching `omarchy_recovery.py:372-502`.
    public func stageFreshRecovery(
      _ request: FreshRecoveryStagingRequest
    ) throws -> FreshRecoveryStagingResult {
      let fm = FileManager.default

      // 1. Verify live host hardware identity, helper-derived signing identity,
      //    target stub/Preboot/ESP APFS container & mount identities, chip boot
      //    mode, and independently derived source-owner bootstrap.
      let verifiedContext = try targetVerifier.verify(request: request)
      let verifiedRequirement = verifiedContext.verifiedSigningRequirement
      guard HelperCodeSigningIdentity.isAcceptedRecoveryRequirement(verifiedRequirement) else {
        throw BootAndRecoveryStagingError.invalidSigningRequirement(verifiedRequirement)
      }
      let configuration = try RecoveryInstallConfiguration(
        target: verifiedContext.verifiedTarget,
        espUUID: verifiedContext.verifiedESPUUID,
        bootMode: request.bootMode,
        deviceIdentifier: verifiedContext.deviceIdentifier,
        bootstrap: verifiedContext.verifiedBootstrap
      )

      // 2. Validate source template exact audit (inventory + modes + cleanliness)
      //    + helper-derived signature. Source template in /Applications or DMG
      //    may be user-owned while staged copies enforce request.walkOptions.
      let sourceWalkOptions = RecoveryBundleInventory.WalkOptions(
        requiredOwner: nil,
        rejectGroupOrWorldWritable: request.walkOptions.rejectGroupOrWorldWritable,
        requireExecutableBit: request.walkOptions.requireExecutableBit,
        ignoreAppleDoubleSidecars: request.walkOptions.ignoreAppleDoubleSidecars,
        requireLocalizedLaunchName: request.walkOptions.requireLocalizedLaunchName,
        rejectHardlinks: request.walkOptions.rejectHardlinks,
        rejectExtendedAttributesAndACLs: request.walkOptions.rejectExtendedAttributesAndACLs,
        allowMacOSProvenanceXattr: request.walkOptions.allowMacOSProvenanceXattr,
        allowMacOSQuarantineXattr: true,
        rejectBSDFlags: request.walkOptions.rejectBSDFlags
      )
      let templateAudit: RecoveryBundleAudit
      do {
        templateAudit = try RecoveryBundleInventory.computeAudit(
          for: request.templateAppURL,
          options: sourceWalkOptions
        )
      } catch {
        throw BootAndRecoveryStagingError.recoveryStagingFailed(
          "source Recovery template inventory invalid: \(error)"
        )
      }
      let templateInventory = templateAudit.inventory
      guard templateAudit.supportedBootModes.contains(request.bootMode) else {
        throw BootAndRecoveryStagingError.recoveryStagingFailed(
          "source Recovery template does not support boot mode \(request.bootMode.rawValue)"
        )
      }
      if let manifestURL = request.templateManifestURL {
        let manifestData = try AtomicProtectedFileWriter.readRegularFile(
          at: manifestURL,
          maximumBytes: 4 << 20
        )
        let expectedManifest: RecoveryBundleInventory
        do {
          expectedManifest = try RecoveryBundleInventory.decodeManifest(manifestData)
        } catch {
          throw BootAndRecoveryStagingError.recoveryStagingFailed(
            "source Recovery manifest invalid"
          )
        }
        guard expectedManifest == templateInventory else {
          throw BootAndRecoveryStagingError.recoveryStagingFailed(
            "source Recovery template differs from manifest"
          )
        }
      }
      do {
        try signatureVerifier.verifyBundle(
          at: request.templateAppURL,
          requirement: verifiedRequirement
        )
      } catch {
        throw BootAndRecoveryStagingError.recoveryStagingFailed(
          "source Recovery template failed signature verification"
        )
      }

      // 4. Read finalized per-install payloads (never embedded in the template).
      let stage1Bytes = try readBoundedPayload(
        at: request.bootObjectURL,
        maxBytes: RecoveryBootMode.maxStage1PayloadBytes
      )
      let stage2MaxBytes =
        request.bootMode == .macho
        ? Stage1BootObjectBuilder.maxConfinedStage2Bytes
        : Stage1BootObjectBuilder.maxStandardStage2Bytes
      let stage2Bytes = try readRelativeBoundedPayload(
        under: request.espMountURL,
        relativePath: request.bootMode.stage2ESPPath,
        maxBytes: stage2MaxBytes
      )
      var firmwareFiles = [String: Data]()
      for relative in Self.requiredVendorFirmware {
        let limit = relative.hasSuffix(".txt") ? (1 << 20) : (256 << 20)
        firmwareFiles[relative] = try readRelativeBoundedPayload(
          under: request.espMountURL,
          relativePath: relative,
          maxBytes: limit
        )
      }
      guard
        let manifestText = String(
          data: firmwareFiles["vendorfw/manifest.txt"] ?? Data(),
          encoding: .utf8
        ),
        !manifestText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
      else {
        throw BootAndRecoveryStagingError.recoveryStagingFailed(
          "finalized device firmware manifest is empty"
        )
      }
      let optionalFirmwareURL = request.espMountURL.appendingPathComponent(
        Self.optionalVendorFirmware,
        isDirectory: false
      )
      var optionalStat = stat()
      if lstat(optionalFirmwareURL.path, &optionalStat) == 0 {
        firmwareFiles[Self.optionalVendorFirmware] = try readRelativeBoundedPayload(
          under: request.espMountURL,
          relativePath: Self.optionalVendorFirmware,
          maxBytes: 16 << 20
        )
      }

      var payloadFiles: [String: Data] = [
        request.bootMode.stage1PayloadRelativePath: stage1Bytes,
        "raw/boot.bin": stage2Bytes,
      ]
      for (name, bytes) in firmwareFiles {
        payloadFiles[name] = bytes
      }

      // 5. Validate existing stub launch marker & legacy step2.sh (strictly bounded
      //    so journal fits safely inside the 128 KiB trust ceiling).
      let system = request.systemVolumeURL
      let markerURL = system.appendingPathComponent(".IAPhysicalMedia")
      let markerBytes = try readBoundedPayload(at: markerURL, maxBytes: Self.maxLaunchMarkerBytes)
      guard
        var launchPlist = try PropertyListSerialization.propertyList(
          from: markerBytes,
          format: nil
        ) as? [String: Any]
      else {
        throw BootAndRecoveryStagingError.recoveryStagingFailed("invalid .IAPhysicalMedia plist")
      }
      launchPlist["AppName"] = InstallerProductIdentity.recoveryAppBundleName
      let updatedMarkerData = try PropertyListSerialization.data(
        fromPropertyList: launchPlist,
        format: .xml,
        options: 0
      )
      var markerStat = stat()
      guard lstat(markerURL.path, &markerStat) == 0,
        (markerStat.st_mode & S_IFMT) == S_IFREG
      else {
        throw BootAndRecoveryStagingError.recoveryStagingFailed("missing .IAPhysicalMedia")
      }
      let markerMode = mode_t(markerStat.st_mode & 0o777)

      let legacyStep2URL = system.appendingPathComponent(
        "Finish Installation.app/Contents/Resources/step2.sh"
      )
      let originalStep2Bytes = try readBoundedPayload(
        at: legacyStep2URL,
        maxBytes: Self.maxLegacyStep2Bytes
      )
      let relativeLauncher =
        Data(
          """
          #!/bin/sh
          set -eu
          resources=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
          exec "$resources/../../../\(InstallerProductIdentity.recoveryAppBundleName)/Contents/MacOS/OmarchyRecovery" "$@"
          """.utf8
        ) + Data([0x0A])

      // 6. Encode install-config.json, AuraPayloads/manifest.json, and exact
      //    omarchy_recovery.py:430-448 publication journal identity.
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.sortedKeys, .prettyPrinted, .withoutEscapingSlashes]
      let configJSON = try encoder.encode(configuration) + Data([0x0A])
      let manifestJSON = try encodePayloadManifest(
        bootMode: request.bootMode,
        firmwareNames: firmwareFiles.keys.sorted(),
        payloadFiles: payloadFiles
      )

      // Exact byte-for-byte parity with omarchy_recovery.py:432:
      // digest(json.dumps(app_inventory(app_source), sort_keys=True).encode())
      let templatePythonSortedBytes = try templateInventory.encodedPythonSortedJSONData()
      let expectedIdentity = RecoveryPublicationIdentity(
        configuration: configuration,
        files: payloadFiles.mapValues { SHA256Digest(hashing: $0).hexadecimal },
        template: SHA256Digest(hashing: templatePythonSortedBytes).hexadecimal
      )
      let expectedIdentityJSON = try JSONEncoder().encode(expectedIdentity)

      let pendingURL = system.appendingPathComponent(".omarchy-recovery-publication.json")
      let journal: RecoveryPublicationJournal
      var pendingStat = stat()
      if lstat(pendingURL.path, &pendingStat) == 0 {
        guard (pendingStat.st_mode & S_IFMT) == S_IFREG,
          pendingStat.st_uid == verifiedContext.expectedJournalOwner,
          (pendingStat.st_mode & 0o077) == 0,
          pendingStat.st_size > 0,
          pendingStat.st_size <= Int64(Self.maxPublicationJournalBytes)
        else {
          throw BootAndRecoveryStagingError.recoveryStagingFailed(
            "Recovery publication record is not trusted"
          )
        }
        let existingBytes = try AtomicProtectedFileWriter.readRegularFile(
          at: pendingURL,
          requiredOwner: verifiedContext.expectedJournalOwner,
          rejectGroupOrWorldWritable: true,
          maximumBytes: Self.maxPublicationJournalBytes
        )
        guard
          let rawJournal = try? JSONSerialization.jsonObject(with: existingBytes) as? [String: Any],
          Set(rawJournal.keys) == ["identity", "launcher", "marker", "markerMode"],
          let rawIdentity = rawJournal["identity"],
          let rawIdentityData = try? PythonSortedJSONEncoder.encode(rawIdentity),
          PythonSortedJSONEncoder.jsonValuesEqual(rawIdentityData, expectedIdentityJSON),
          let existing = try? JSONDecoder().decode(
            RecoveryPublicationJournal.self,
            from: existingBytes
          ),
          existing.identity == expectedIdentity,
          let savedLauncher = Data(base64Encoded: existing.launcher),
          savedLauncher.count <= Self.maxLegacyStep2Bytes,
          let savedMarker = Data(base64Encoded: existing.marker),
          savedMarker.count <= Self.maxLaunchMarkerBytes,
          (0...0o777).contains(existing.markerMode)
        else {
          throw BootAndRecoveryStagingError.recoveryStagingFailed(
            "interrupted Recovery publication belongs to another operation"
          )
        }
        journal = existing
      } else if errno == ENOENT {
        journal = RecoveryPublicationJournal(
          identity: expectedIdentity,
          launcher: originalStep2Bytes.base64EncodedString(),
          marker: markerBytes.base64EncodedString(),
          markerMode: Int(markerMode)
        )
      } else {
        throw BootAndRecoveryStagingError.recoveryStagingFailed(
          "cannot inspect Recovery publication record"
        )
      }

      // 7. Non-destructive resume check (omarchy_recovery.py:449-453): if either
      //    destination root already exists, verify it matches this exact
      //    operation — NEVER delete an existing root before replacement!
      let destinationAppURL = system.appendingPathComponent(
        InstallerProductIdentity.recoveryAppBundleName,
        isDirectory: true
      )
      let installDataURL = try RecoveryInstallData.directory(system: system)

      let destinationAppExists = try verifyExistingDestinationAppIfPresent(
        at: destinationAppURL,
        expectedAudit: templateAudit,
        requirement: verifiedRequirement,
        walkOptions: request.walkOptions
      )
      let installDataExists = try verifyExistingInstallDataIfPresent(
        at: installDataURL,
        expectedConfigJSON: configJSON,
        expectedManifestJSON: manifestJSON,
        expectedPayloads: payloadFiles,
        requiredOwner: request.walkOptions.requiredOwner
      )

      // Encode journal in Python json.dumps(journal, sort_keys=True) format
      // for full bidirectional resume compatibility with omarchy_recovery.py.
      let journalObject = try JSONSerialization.jsonObject(
        with: try JSONEncoder().encode(journal)
      )
      let journalData = try PythonSortedJSONEncoder.encode(journalObject)
      guard journalData.count <= Self.maxPublicationJournalBytes else {
        throw BootAndRecoveryStagingError.recoveryStagingFailed(
          "Recovery publication journal exceeds maximum size"
        )
      }

      // 8. Stage only what is missing into private scratch, write journal, and move atomically.
      if !destinationAppExists || !installDataExists {
        let scratchURL = system.appendingPathComponent(
          ".omarchy-recovery-stage-\(UUID().uuidString.lowercased())",
          isDirectory: true
        )
        try fm.createDirectory(
          at: scratchURL,
          withIntermediateDirectories: false,
          attributes: [.posixPermissions: 0o700]
        )
        defer { try? fm.removeItem(at: scratchURL) }

        let stagedAppURL = scratchURL.appendingPathComponent(
          InstallerProductIdentity.recoveryAppBundleName,
          isDirectory: true
        )
        if !destinationAppExists {
          try copyBundleWithoutAppleDouble(from: request.templateAppURL, to: stagedAppURL)
          try verifyStagedApp(
            at: stagedAppURL,
            expectedAudit: templateAudit,
            requirement: verifiedRequirement,
            walkOptions: request.walkOptions
          )
          try RecoveryFileTransaction.flushTree(stagedAppURL)
        }

        let stagedDataURL = scratchURL.appendingPathComponent("InstallData", isDirectory: true)
        if !installDataExists {
          try fm.createDirectory(
            at: stagedDataURL,
            withIntermediateDirectories: false,
            attributes: [.posixPermissions: 0o700]
          )
          try AtomicProtectedFileWriter.write(
            configJSON,
            to: stagedDataURL.appendingPathComponent("install-config.json"),
            mode: 0o600
          )
          let payloadsRoot = stagedDataURL.appendingPathComponent(
            "AuraPayloads",
            isDirectory: true
          )
          for (relativeName, bytes) in payloadFiles.sorted(by: { $0.key < $1.key }) {
            let outputURL = payloadsRoot.appendingPathComponent(relativeName)
            try fm.createDirectory(
              at: outputURL.deletingLastPathComponent(),
              withIntermediateDirectories: true,
              attributes: [.posixPermissions: 0o700]
            )
            try AtomicProtectedFileWriter.write(bytes, to: outputURL, mode: 0o600)
          }
          try AtomicProtectedFileWriter.write(
            manifestJSON,
            to: payloadsRoot.appendingPathComponent("manifest.json"),
            mode: 0o600
          )
          try verifyInstallDataTree(
            at: stagedDataURL,
            expectedConfigJSON: configJSON,
            expectedManifestJSON: manifestJSON,
            expectedPayloads: payloadFiles,
            requiredOwner: request.walkOptions.requiredOwner
          )
          try RecoveryFileTransaction.flushTree(stagedDataURL)
        }

        // Persist the bound journal BEFORE exposing either root.
        try AtomicProtectedFileWriter.write(journalData, to: pendingURL, mode: 0o600)

        if !installDataExists {
          var parent = system
          for component in RecoveryInstallData.relativePath.split(separator: "/").dropLast() {
            let next = parent.appendingPathComponent(String(component), isDirectory: true)
            if !fm.fileExists(atPath: next.path) {
              try fm.createDirectory(
                at: next,
                withIntermediateDirectories: false,
                attributes: [.posixPermissions: 0o700]
              )
              _ = Darwin.chmod(next.path, 0o700)
              try RecoveryFileTransaction.flushDirectory(parent)
            }
            parent = next
          }
          _ = try RecoveryInstallData.directory(system: system)
          try fm.moveItem(at: stagedDataURL, to: installDataURL)
          try RecoveryFileTransaction.flushDirectory(installDataURL.deletingLastPathComponent())
        }
        if !destinationAppExists {
          try fm.moveItem(at: stagedAppURL, to: destinationAppURL)
          try RecoveryFileTransaction.flushDirectory(system)
        }
      }

      // 9. Post-publish verification + atomic step2.sh / .IAPhysicalMedia switch
      //    with fail-closed rollback and fail-closed journal unlink.
      do {
        if lstat(pendingURL.path, &pendingStat) != 0 {
          try AtomicProtectedFileWriter.write(journalData, to: pendingURL, mode: 0o600)
        }
        try verifyStagedApp(
          at: destinationAppURL,
          expectedAudit: templateAudit,
          requirement: verifiedRequirement,
          walkOptions: request.walkOptions
        )
        try verifyInstallDataTree(
          at: try RecoveryInstallData.directory(system: system),
          expectedConfigJSON: configJSON,
          expectedManifestJSON: manifestJSON,
          expectedPayloads: payloadFiles,
          requiredOwner: request.walkOptions.requiredOwner
        )
        try AtomicProtectedFileWriter.write(relativeLauncher, to: legacyStep2URL, mode: 0o755)
        try AtomicProtectedFileWriter.write(
          updatedMarkerData,
          to: markerURL,
          mode: mode_t(journal.markerMode)
        )
      } catch {
        let originalError = error
        do {
          guard let savedLauncher = Data(base64Encoded: journal.launcher),
            let savedMarker = Data(base64Encoded: journal.marker)
          else {
            throw BootAndRecoveryStagingError.recoveryStagingFailed(
              "corrupted rollback data in publication journal"
            )
          }
          try AtomicProtectedFileWriter.write(savedLauncher, to: legacyStep2URL, mode: 0o755)
          try AtomicProtectedFileWriter.write(
            savedMarker,
            to: markerURL,
            mode: mode_t(journal.markerMode)
          )
        } catch let rollbackError {
          throw BootAndRecoveryStagingError.recoveryStagingRollbackFailed(
            original: String(describing: originalError),
            rollback: String(describing: rollbackError)
          )
        }
        throw originalError
      }

      guard unlink(pendingURL.path) == 0 else {
        throw BootAndRecoveryStagingError.recoveryStagingFailed(
          "cannot remove Recovery publication journal (errno \(errno))"
        )
      }
      try RecoveryFileTransaction.flushDirectory(system)

      // Convenience /setup launcher for paired 1TR Terminal fallback.
      try? RecoveryAccountHandoff.writeManualSetupLauncher(in: system)

      return FreshRecoveryStagingResult(
        inventory: templateInventory,
        configuration: configuration,
        stage1SHA256: SHA256Digest(hashing: stage1Bytes),
        stage2SHA256: SHA256Digest(hashing: stage2Bytes)
      )
    }

    // MARK: - Publication Journal Models & Verification Helpers

    private struct RecoveryPublicationIdentity: Codable, Equatable {
      let configuration: RecoveryInstallConfiguration
      let files: [String: String]
      let template: String
    }

    private struct RecoveryPublicationJournal: Codable, Equatable {
      let identity: RecoveryPublicationIdentity
      let launcher: String
      let marker: String
      let markerMode: Int
    }

    private func verifyExistingDestinationAppIfPresent(
      at destination: URL,
      expectedAudit: RecoveryBundleAudit,
      requirement: String,
      walkOptions: RecoveryBundleInventory.WalkOptions
    ) throws -> Bool {
      var st = stat()
      if lstat(destination.path, &st) != 0 {
        if errno == ENOENT { return false }
        throw BootAndRecoveryStagingError.recoveryStagingFailed(
          "cannot inspect existing Recovery app"
        )
      }
      guard (st.st_mode & S_IFMT) == S_IFDIR else {
        throw BootAndRecoveryStagingError.recoveryStagingFailed(
          "existing Recovery app path is not a directory"
        )
      }
      try verifyStagedApp(
        at: destination,
        expectedAudit: expectedAudit,
        requirement: requirement,
        walkOptions: walkOptions
      )
      return true
    }

    private func verifyStagedApp(
      at appURL: URL,
      expectedAudit: RecoveryBundleAudit,
      requirement: String,
      walkOptions: RecoveryBundleInventory.WalkOptions
    ) throws {
      let observed: RecoveryBundleAudit
      do {
        observed = try RecoveryBundleInventory.computeAudit(for: appURL, options: walkOptions)
      } catch {
        throw BootAndRecoveryStagingError.recoveryStagingFailed(
          "staged Recovery app inventory verification failed: \(error)"
        )
      }
      guard observed == expectedAudit else {
        throw BootAndRecoveryStagingError.recoveryStagingFailed(
          "staged Recovery app differs from approved template inventory or modes"
        )
      }
      do {
        try signatureVerifier.verifyBundle(at: appURL, requirement: requirement)
      } catch {
        throw BootAndRecoveryStagingError.recoveryStagingFailed(
          "staged Recovery app failed signature verification"
        )
      }
    }

    private func verifyExistingInstallDataIfPresent(
      at installDataURL: URL,
      expectedConfigJSON: Data,
      expectedManifestJSON: Data,
      expectedPayloads: [String: Data],
      requiredOwner: uid_t?
    ) throws -> Bool {
      var st = stat()
      if lstat(installDataURL.path, &st) != 0 {
        if errno == ENOENT { return false }
        throw BootAndRecoveryStagingError.recoveryStagingFailed(
          "cannot inspect existing Recovery InstallData"
        )
      }
      guard (st.st_mode & S_IFMT) == S_IFDIR else {
        throw BootAndRecoveryStagingError.recoveryStagingFailed(
          "existing Recovery InstallData path is not a directory"
        )
      }
      try verifyInstallDataTree(
        at: installDataURL,
        expectedConfigJSON: expectedConfigJSON,
        expectedManifestJSON: expectedManifestJSON,
        expectedPayloads: expectedPayloads,
        requiredOwner: requiredOwner
      )
      return true
    }

    /// Maximum file sizes enforced by `RecoveryAccountCore` / `RecoveryActions`
    /// when reading staged `InstallData` in Recovery OS.
    private static let maxRecoveryConfigBytes: Int64 = 65_536
    private static let maxRecoveryManifestBytes: Int64 = 1_048_576
    private static let maxRecoveryPayloadBytes: Int64 = 256 << 20

    private static func maximumInstallDataBytes(for relativePath: String) -> Int64 {
      switch relativePath {
      case "install-config.json":
        return maxRecoveryConfigBytes
      case "AuraPayloads/manifest.json":
        return maxRecoveryManifestBytes
      default:
        return maxRecoveryPayloadBytes
      }
    }

    private func verifyInstallDataTree(
      at root: URL,
      expectedConfigJSON: Data,
      expectedManifestJSON: Data,
      expectedPayloads: [String: Data],
      requiredOwner: uid_t?
    ) throws {
      var expectedFiles: [String: Data] = [
        "install-config.json": expectedConfigJSON,
        "AuraPayloads/manifest.json": expectedManifestJSON,
      ]
      for (name, bytes) in expectedPayloads {
        expectedFiles["AuraPayloads/\(name)"] = bytes
      }

      let rootFD = Darwin.open(root.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      guard rootFD >= 0 else {
        throw BootAndRecoveryStagingError.recoveryStagingFailed("cannot open InstallData")
      }
      var rootStat = stat()
      guard fstat(rootFD, &rootStat) == 0,
        (rootStat.st_mode & S_IFMT) == S_IFDIR,
        (rootStat.st_mode & 0o022) == 0,
        requiredOwner == nil || rootStat.st_uid == requiredOwner
      else {
        Darwin.close(rootFD)
        throw BootAndRecoveryStagingError.recoveryStagingFailed(
          "unsafe InstallData root ownership or permissions"
        )
      }

      var observedFiles = [String: Data]()
      try collectInstallDataFiles(
        directoryFD: rootFD,
        rootDevice: rootStat.st_dev,
        requiredOwner: requiredOwner,
        prefix: "",
        into: &observedFiles
      )
      guard Set(observedFiles.keys) == Set(expectedFiles.keys) else {
        throw BootAndRecoveryStagingError.recoveryStagingFailed(
          "existing Recovery installation data is incomplete or changed"
        )
      }
      let jsonPaths: Set<String> = ["install-config.json", "AuraPayloads/manifest.json"]
      for (path, expectedData) in expectedFiles {
        guard let observed = observedFiles[path] else {
          throw BootAndRecoveryStagingError.recoveryStagingFailed(
            "existing Recovery installation data missing \(path)"
          )
        }
        let matches =
          jsonPaths.contains(path)
          ? PythonSortedJSONEncoder.jsonValuesEqual(observed, expectedData)
          : observed == expectedData
        guard matches else {
          throw BootAndRecoveryStagingError.recoveryStagingFailed(
            "existing Recovery installation data content mismatch at \(path)"
          )
        }
      }
    }

    private func collectInstallDataFiles(
      directoryFD: Int32,
      rootDevice: dev_t,
      requiredOwner: uid_t?,
      prefix: String,
      into files: inout [String: Data]
    ) throws {
      guard let stream = fdopendir(directoryFD) else {
        Darwin.close(directoryFD)
        throw BootAndRecoveryStagingError.recoveryStagingFailed("cannot read InstallData dir")
      }
      defer { closedir(stream) }
      while true {
        errno = 0
        guard let entry = readdir(stream) else {
          if errno != 0 {
            throw BootAndRecoveryStagingError.recoveryStagingFailed("readdir failed on InstallData")
          }
          break
        }
        guard let name = RecoveryBundleInventory.strictEntryName(from: entry.pointee) else {
          throw BootAndRecoveryStagingError.recoveryStagingFailed(
            "non-UTF-8 entry in InstallData"
          )
        }
        if name == "." || name == ".." { continue }
        let relative = prefix.isEmpty ? name : "\(prefix)/\(name)"
        var st = stat()
        guard fstatat(dirfd(stream), name, &st, AT_SYMLINK_NOFOLLOW) == 0,
          st.st_dev == rootDevice,
          (st.st_mode & 0o022) == 0,
          requiredOwner == nil || st.st_uid == requiredOwner
        else {
          throw BootAndRecoveryStagingError.recoveryStagingFailed(
            "unsafe Recovery installation data entry"
          )
        }
        let type = st.st_mode & S_IFMT
        if type == S_IFDIR {
          let childFD = openat(
            dirfd(stream),
            name,
            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
          )
          guard childFD >= 0 else {
            throw BootAndRecoveryStagingError.recoveryStagingFailed(
              "unsafe Recovery installation data subdir"
            )
          }
          var childStat = stat()
          guard fstat(childFD, &childStat) == 0,
            (childStat.st_mode & S_IFMT) == S_IFDIR,
            childStat.st_dev == rootDevice,
            (childStat.st_mode & 0o022) == 0,
            requiredOwner == nil || childStat.st_uid == requiredOwner
          else {
            Darwin.close(childFD)
            throw BootAndRecoveryStagingError.recoveryStagingFailed(
              "unsafe Recovery installation data subdir ownership or permissions"
            )
          }
          try collectInstallDataFiles(
            directoryFD: childFD,
            rootDevice: rootDevice,
            requiredOwner: requiredOwner,
            prefix: relative,
            into: &files
          )
        } else if type == S_IFREG {
          let fileFD = openat(
            dirfd(stream),
            name,
            O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
          )
          guard fileFD >= 0 else {
            throw BootAndRecoveryStagingError.recoveryStagingFailed(
              "unsafe Recovery installation data file"
            )
          }
          defer { Darwin.close(fileFD) }
          var openStat = stat()
          let maxBytes = Self.maximumInstallDataBytes(for: relative)
          guard fstat(fileFD, &openStat) == 0,
            (openStat.st_mode & S_IFMT) == S_IFREG,
            openStat.st_dev == rootDevice,
            openStat.st_nlink == 1,
            (openStat.st_mode & 0o022) == 0,
            requiredOwner == nil || openStat.st_uid == requiredOwner,
            openStat.st_size > 0,
            openStat.st_size <= maxBytes
          else {
            throw BootAndRecoveryStagingError.recoveryStagingFailed(
              "invalid Recovery installation data file"
            )
          }
          guard files[relative] == nil else {
            throw BootAndRecoveryStagingError.recoveryStagingFailed(
              "duplicate canonical entry in Recovery installation data"
            )
          }
          files[relative] = try readFileDescriptor(fileFD, expectedSize: Int(openStat.st_size))
        } else {
          throw BootAndRecoveryStagingError.recoveryStagingFailed(
            "non-regular entry in Recovery installation data"
          )
        }
      }
    }

    private func readBoundedPayload(at url: URL, maxBytes: Int) throws -> Data {
      let bytes: Data
      do {
        bytes = try AtomicProtectedFileWriter.readRegularFile(at: url, maximumBytes: maxBytes)
      } catch {
        throw BootAndRecoveryStagingError.recoveryStagingFailed(
          "missing or unsafe payload \(url.lastPathComponent)"
        )
      }
      guard !bytes.isEmpty else {
        throw BootAndRecoveryStagingError.recoveryStagingFailed(
          "empty payload \(url.lastPathComponent)"
        )
      }
      return bytes
    }

    private func readRelativeBoundedPayload(
      under root: URL,
      relativePath: String,
      maxBytes: Int
    ) throws -> Data {
      let components = relativePath.split(separator: "/").map(String.init)
      let bytes: Data
      do {
        bytes = try AtomicProtectedFileWriter.readRelativeRegularFile(
          under: root,
          components: components,
          maximumBytes: maxBytes
        )
      } catch {
        throw BootAndRecoveryStagingError.recoveryStagingFailed(
          "missing or unsafe payload \(relativePath)"
        )
      }
      guard !bytes.isEmpty else {
        throw BootAndRecoveryStagingError.recoveryStagingFailed("empty payload \(relativePath)")
      }
      return bytes
    }

    private func encodePayloadManifest(
      bootMode: RecoveryBootMode,
      firmwareNames: [String],
      payloadFiles: [String: Data]
    ) throws -> Data {
      struct ModeEntry: Encodable {
        let espPath: String
      }
      struct PayloadManifest: Encodable {
        let schema = 2
        let defaultMode: String
        let nestedVirtualization = false
        let modes: [String: ModeEntry]
        let vendorFirmware: [String]
        let files: [String: RecoveryBundleFileIdentity]
      }
      var files = [String: RecoveryBundleFileIdentity]()
      for (name, bytes) in payloadFiles {
        files[name] = RecoveryBundleFileIdentity(
          sha256: SHA256Digest(hashing: bytes).hexadecimal,
          bytes: bytes.count
        )
      }
      let manifest = PayloadManifest(
        defaultMode: bootMode.rawValue,
        modes: [bootMode.rawValue: ModeEntry(espPath: bootMode.stage2ESPPath)],
        vendorFirmware: firmwareNames,
        files: files
      )
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.sortedKeys, .prettyPrinted, .withoutEscapingSlashes]
      return try encoder.encode(manifest) + Data([0x0A])
    }

    private func copyBundleWithoutAppleDouble(from source: URL, to destination: URL) throws {
      let sourceFD = Darwin.open(
        source.path,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard sourceFD >= 0 else {
        throw BootAndRecoveryStagingError.recoveryStagingFailed("cannot open Recovery template")
      }
      var rootStat = stat()
      guard fstat(sourceFD, &rootStat) == 0, (rootStat.st_mode & S_IFMT) == S_IFDIR else {
        Darwin.close(sourceFD)
        throw BootAndRecoveryStagingError.recoveryStagingFailed("unsafe Recovery template root")
      }
      let rootMode = mode_t(rootStat.st_mode & 0o755)
      try FileManager.default.createDirectory(
        at: destination,
        withIntermediateDirectories: false
      )
      guard Darwin.chmod(destination.path, rootMode) == 0 else {
        throw BootAndRecoveryStagingError.recoveryStagingFailed("cannot set template root mode")
      }
      try copyDirectoryDescriptor(
        sourceFD: sourceFD,
        rootDevice: rootStat.st_dev,
        relativePrefix: "",
        destinationRoot: destination
      )
    }

    private func copyDirectoryDescriptor(
      sourceFD: Int32,
      rootDevice: dev_t,
      relativePrefix: String,
      destinationRoot: URL
    ) throws {
      guard let dir = fdopendir(sourceFD) else {
        Darwin.close(sourceFD)
        throw BootAndRecoveryStagingError.recoveryStagingFailed(
          "cannot enumerate template directory"
        )
      }
      defer { closedir(dir) }

      var names = [String]()
      var seenNames = Set<String>()
      while true {
        errno = 0
        guard let entry = readdir(dir) else {
          if errno != 0 {
            throw BootAndRecoveryStagingError.recoveryStagingFailed(
              "readdir failed on Recovery template"
            )
          }
          break
        }
        guard let name = RecoveryBundleInventory.strictEntryName(from: entry.pointee) else {
          throw BootAndRecoveryStagingError.recoveryStagingFailed(
            "non-UTF-8 entry in Recovery template"
          )
        }
        if name == "." || name == ".." { continue }
        guard seenNames.insert(name).inserted else {
          throw BootAndRecoveryStagingError.recoveryStagingFailed(
            "duplicate canonical entry in Recovery template"
          )
        }
        names.append(name)
      }
      names.sort { $0.utf8.lexicographicallyPrecedes($1.utf8) }

      for name in names {
        let relative = relativePrefix.isEmpty ? name : "\(relativePrefix)/\(name)"
        var entryStat = stat()
        guard fstatat(dirfd(dir), name, &entryStat, AT_SYMLINK_NOFOLLOW) == 0,
          entryStat.st_dev == rootDevice
        else {
          throw BootAndRecoveryStagingError.recoveryStagingFailed("unreadable template entry")
        }
        let fileType = entryStat.st_mode & S_IFMT
        let targetURL = destinationRoot.appendingPathComponent(relative)
        if fileType == S_IFDIR {
          let childFD = openat(
            dirfd(dir),
            name,
            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
          )
          guard childFD >= 0 else {
            throw BootAndRecoveryStagingError.recoveryStagingFailed("unsafe template directory")
          }
          var childStat = stat()
          guard fstat(childFD, &childStat) == 0,
            (childStat.st_mode & S_IFMT) == S_IFDIR,
            childStat.st_dev == rootDevice
          else {
            Darwin.close(childFD)
            throw BootAndRecoveryStagingError.recoveryStagingFailed("unsafe template directory")
          }
          let dirMode = mode_t(childStat.st_mode & 0o755)
          try FileManager.default.createDirectory(
            at: targetURL,
            withIntermediateDirectories: false
          )
          guard Darwin.chmod(targetURL.path, dirMode) == 0 else {
            Darwin.close(childFD)
            throw BootAndRecoveryStagingError.recoveryStagingFailed(
              "cannot set template directory mode"
            )
          }
          try copyDirectoryDescriptor(
            sourceFD: childFD,
            rootDevice: rootDevice,
            relativePrefix: relative,
            destinationRoot: destinationRoot
          )
        } else if fileType == S_IFREG {
          let fileFD = openat(
            dirfd(dir),
            name,
            O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
          )
          guard fileFD >= 0 else {
            throw BootAndRecoveryStagingError.recoveryStagingFailed("unsafe template file")
          }
          defer { Darwin.close(fileFD) }
          var openedStat = stat()
          guard fstat(fileFD, &openedStat) == 0,
            (openedStat.st_mode & S_IFMT) == S_IFREG,
            openedStat.st_dev == rootDevice,
            openedStat.st_size >= 0,
            openedStat.st_size <= Int64(RecoveryBundleInventory.maxFileBytes)
          else {
            throw BootAndRecoveryStagingError.recoveryStagingFailed("invalid template file")
          }
          let bytes = try readFileDescriptor(
            fileFD,
            expectedSize: Int(openedStat.st_size)
          )
          if let companion = RecoveryBundleInventory.appleDoubleCompanionName(for: name),
            bytes.count >= RecoveryBundleInventory.appleDoubleMagic.count,
            Array(bytes.prefix(RecoveryBundleInventory.appleDoubleMagic.count))
              == RecoveryBundleInventory.appleDoubleMagic
          {
            var compStat = stat()
            if fstatat(dirfd(dir), companion, &compStat, AT_SYMLINK_NOFOLLOW) == 0 {
              continue
            }
          }
          // Preserve exact non-group/world-writable POSIX permissions from the
          // approved template so exact mode parity holds on exact-match skip.
          let sanitizedMode = mode_t(openedStat.st_mode & 0o755)
          let mode: mode_t =
            relative == RecoveryBundleInventory.executableRelativePath
            ? (sanitizedMode | 0o700)
            : sanitizedMode
          try AtomicProtectedFileWriter.write(bytes, to: targetURL, mode: mode)
        } else {
          throw BootAndRecoveryStagingError.recoveryStagingFailed(
            "non-regular entry in Recovery template"
          )
        }
      }
    }

    private func readFileDescriptor(_ fd: Int32, expectedSize: Int) throws -> Data {
      if expectedSize == 0 { return Data() }
      var result = Data(capacity: expectedSize)
      var buffer = [UInt8](repeating: 0, count: min(65_536, expectedSize + 1))
      while true {
        let count = buffer.withUnsafeMutableBytes { raw -> Int in
          guard let base = raw.baseAddress else { return 0 }
          return Darwin.read(fd, base, raw.count)
        }
        if count < 0 {
          if errno == EINTR { continue }
          throw BootAndRecoveryStagingError.recoveryStagingFailed("template read failed")
        }
        if count == 0 { break }
        result.append(contentsOf: buffer.prefix(count))
        guard result.count <= expectedSize else {
          throw BootAndRecoveryStagingError.recoveryStagingFailed("template file grew")
        }
      }
      guard result.count == expectedSize else {
        throw BootAndRecoveryStagingError.recoveryStagingFailed("template file truncated")
      }
      return result
    }
  }
#endif
