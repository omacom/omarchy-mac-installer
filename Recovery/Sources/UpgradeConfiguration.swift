import Foundation

enum UpgradeConfigurationError: Error, LocalizedError {
  case missingOrInvalid
  case unexpectedUpgradeFile
  case invalidBootMode

  var errorDescription: String? {
    switch self {
    case .missingOrInvalid:
      return
        "This upgrade is missing valid target configuration. Nothing was changed. Run the upgrade preparation step again."
    case .unexpectedUpgradeFile:
      return
        "Found unexpected upgrade configuration on a fresh installation. Nothing was changed."
    case .invalidBootMode:
      return
        "Firmware upgrade requires Mach-O startup software; raw boot enrollment is refused. Nothing was changed."
    }
  }
}

/// Strict UUID-bound target file written by the macOS installer
/// (`Aurora/Recovery/InstallData/upgrade-config.json`, schema 1).
/// Missing, malformed, or mismatched UUIDs fail closed before any write.
struct UpgradeConfiguration: Decodable, Equatable {
  let schema: Int
  let operation: String
  let targetFirmware: String
  let targetVolumeName: String
  let targetSystemUUID: String
  let targetGroupUUID: String
  let targetPrebootUUID: String
  let targetContainerUUID: String
  let targetESPUUID: String
  let oldVolumeName: String
  let oldSystemUUID: String
  let oldGroupUUID: String
  let oldContainerUUID: String
  let oldESPUUID: String
  let sharedESP: Bool

  static let fileName = "upgrade-config.json"

  #if OMARCHY_STEP2_PREVIEW
    static let samplePreview = UpgradeConfiguration(
      schema: 1,
      operation: "upgrade",
      targetFirmware: "27.2",
      targetVolumeName: "Omarchy 27.2",
      targetSystemUUID: "11111111-1111-4111-8111-111111111111",
      targetGroupUUID: "22222222-2222-4222-8222-222222222222",
      targetPrebootUUID: "33333333-3333-4333-8333-333333333333",
      targetContainerUUID: "44444444-4444-4444-8444-444444444444",
      targetESPUUID: "99999999-9999-4999-8999-999999999999",
      oldVolumeName: "Omarchy",
      oldSystemUUID: "66666666-6666-4666-8666-666666666666",
      oldGroupUUID: "77777777-7777-4777-8777-777777777777",
      oldContainerUUID: "88888888-8888-4888-8888-888888888888",
      oldESPUUID: "99999999-9999-4999-8999-999999999999",
      sharedESP: true)
  #endif

  var promptContext: AuthorizationPrompt.UpgradeContext {
    AuthorizationPrompt.UpgradeContext(
      targetVolumeName: targetVolumeName,
      targetFirmware: targetFirmware,
      oldVolumeName: oldVolumeName)
  }

  private static func isValidUUID(_ value: String) -> Bool {
    guard let uuid = UUID(uuidString: value), uuid.uuidString == value,
      value != "00000000-0000-0000-0000-000000000000"
    else { return false }
    return true
  }

  private static func isValidVolumeName(_ value: String) -> Bool {
    !value.isEmpty && value.count <= 80 && !value.contains("/")
      && value.unicodeScalars.allSatisfy { !CharacterSet.controlCharacters.contains($0) }
  }

  private static func isValidFirmwareVersion(_ value: String) -> Bool {
    let parts = value.split(separator: ".", omittingEmptySubsequences: false)
    guard parts.count == 2 || parts.count == 3 else { return false }
    return parts.allSatisfy { part in
      !part.isEmpty && part.count <= 6
        && part.unicodeScalars.allSatisfy { $0.value >= 48 && $0.value <= 57 }
    }
  }

  static func decode(_ data: Data, matching config: InstallConfiguration) throws
    -> UpgradeConfiguration
  {
    let expectedKeys: Set<String> = [
      "schema", "operation", "targetFirmware",
      "targetVolumeName", "targetSystemUUID", "targetGroupUUID",
      "targetPrebootUUID", "targetContainerUUID", "targetESPUUID",
      "oldVolumeName", "oldSystemUUID", "oldGroupUUID",
      "oldContainerUUID", "oldESPUUID", "sharedESP",
    ]
    func isJSONBool(_ value: Any?) -> Bool {
      guard let number = value as? NSNumber else { return false }
      return CFGetTypeID(number) == CFBooleanGetTypeID()
    }
    guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
      Set(object.keys) == expectedKeys,
      isJSONBool(object["sharedESP"]),
      !isJSONBool(object["schema"])
    else { throw UpgradeConfigurationError.missingOrInvalid }

    let decoded: UpgradeConfiguration
    do {
      decoded = try JSONDecoder().decode(Self.self, from: data)
    } catch {
      throw UpgradeConfigurationError.missingOrInvalid
    }

    guard decoded.schema == 1,
      decoded.operation == "upgrade",
      isValidFirmwareVersion(decoded.targetFirmware),
      isValidVolumeName(decoded.targetVolumeName),
      isValidVolumeName(decoded.oldVolumeName),
      decoded.targetVolumeName != decoded.oldVolumeName
    else { throw UpgradeConfigurationError.missingOrInvalid }

    guard config.mode.isMachO else {
      throw UpgradeConfigurationError.invalidBootMode
    }

    let allUUIDs = [
      decoded.targetSystemUUID, decoded.targetGroupUUID, decoded.targetPrebootUUID,
      decoded.targetContainerUUID, decoded.targetESPUUID,
      decoded.oldSystemUUID, decoded.oldGroupUUID, decoded.oldContainerUUID,
      decoded.oldESPUUID,
    ]
    guard allUUIDs.allSatisfy(isValidUUID) else {
      throw UpgradeConfigurationError.missingOrInvalid
    }

    // Target identity must match install-config.json strictly by UUID and name.
    guard decoded.targetVolumeName == config.volumeName,
      decoded.targetSystemUUID == config.systemUUID,
      decoded.targetGroupUUID == config.groupUUID,
      decoded.targetPrebootUUID == config.prebootUUID,
      decoded.targetESPUUID == config.espUUID
    else { throw UpgradeConfigurationError.missingOrInvalid }

    // Old startup area must be strictly distinct from the new 27.2 area.
    guard decoded.oldSystemUUID != decoded.targetSystemUUID,
      decoded.oldGroupUUID != decoded.targetGroupUUID,
      decoded.oldContainerUUID != decoded.targetContainerUUID
    else { throw UpgradeConfigurationError.missingOrInvalid }

    // Single shared EFI partition on all supported Macs (`sharedESP == true`
    // and `targetESPUUID == oldESPUUID`).
    guard decoded.sharedESP, decoded.targetESPUUID == decoded.oldESPUUID else {
      throw UpgradeConfigurationError.missingOrInvalid
    }

    // Never collide with the macOS bootstrap source volume or group.
    if let bootstrap = config.bootstrap {
      guard decoded.oldGroupUUID != bootstrap.sourceGroupUUID,
        decoded.oldSystemUUID != bootstrap.sourceSystemUUID,
        decoded.targetGroupUUID != bootstrap.sourceGroupUUID,
        decoded.targetSystemUUID != bootstrap.sourceSystemUUID
      else { throw UpgradeConfigurationError.missingOrInvalid }
    }

    return decoded
  }
}

enum UpgradeStartupSelectionOutcome: Equatable {
  case selected
  case selectionFailed(targetVolumeName: String, oldVolumeName: String, detail: String)
}

enum UpgradeLaunchSurface: Equatable {
  case install
  case repairStartup
  case upgradeAlreadyComplete
}

enum UpgradeSecondRunAction: Equatable {
  case requireRecovery
  case completeSelected
  case promptStartupDiskSelection(outcome: UpgradeStartupSelectionOutcome)
  case completeNotSelected(outcome: UpgradeStartupSelectionOutcome)
}

enum UpgradeRuntime {
  static func launchSurface(isUpgrade: Bool, hasInstallationReceipt: Bool) -> UpgradeLaunchSurface {
    guard hasInstallationReceipt else { return .install }
    return isUpgrade ? .upgradeAlreadyComplete : .repairStartup
  }

  static func allowsRepairOrTuning(isUpgrade: Bool) -> Bool { !isUpgrade }

  static func progressSteps(targetVolumeName: String) -> [String] {
    [
      "Checking upgrade files",
      "Checking \(targetVolumeName)",
      "Authorizing \(targetVolumeName)",
      "Installing startup software",
      "Finishing upgrade",
      "Selecting \(targetVolumeName) as startup disk",
    ]
  }

  static func bundleChangedMessage(isUpgrade: Bool) -> String {
    if isUpgrade {
      return
        "The upgrade files changed. Run Upgrade Firmware in macOS again before restarting."
    }
    return "The installed startup bundle changed. Restore it before restarting."
  }

  /// Never claims "Restart to start Omarchy on <fw>." unless `outcome == .selected`
  /// (verified live via `targetIsDefaultBoot()`).
  static func completionMessage(
    upgrade: AuthorizationPrompt.UpgradeContext,
    outcome: UpgradeStartupSelectionOutcome?,
    alreadyComplete: Bool
  ) -> String {
    switch outcome {
    case .selected:
      let help = "If it doesn’t start, hold the power button and choose \(upgrade.oldVolumeName)."
      if alreadyComplete {
        return
          "\(upgrade.targetVolumeName) is ready. Restart to start Omarchy on \(upgrade.targetFirmware).\n\n\(help)"
      }
      return "Restart to start Omarchy on \(upgrade.targetFirmware).\n\n\(help)"
    case .selectionFailed(let target, let old, _):
      return
        "\(target) is approved, but isn’t selected as the startup disk yet. Choose \(target) in Startup Disk, or hold the power button and choose \(target) (or \(old) if it doesn’t start)."
    case nil:
      return "Checking startup disk for \(upgrade.targetVolumeName)…"
    }
  }

  static func secondRunAction(
    inRecovery: Bool,
    targetVolumeName: String,
    oldVolumeName: String,
    isTargetDefault: () throws -> Bool,
    hasOwner: Bool
  ) -> UpgradeSecondRunAction {
    guard inRecovery else { return .requireRecovery }
    let detail: String
    do {
      if try isTargetDefault() {
        return .completeSelected
      }
      detail = "“\(targetVolumeName)” is not yet the default startup disk."
    } catch {
      detail = error.localizedDescription
    }
    let outcome = UpgradeStartupSelectionOutcome.selectionFailed(
      targetVolumeName: targetVolumeName, oldVolumeName: oldVolumeName, detail: detail)
    return hasOwner
      ? .promptStartupDiskSelection(outcome: outcome)
      : .completeNotSelected(outcome: outcome)
  }

  static func refreshedStartupSelection(
    targetVolumeName: String,
    oldVolumeName: String,
    isTargetDefault: () throws -> Bool
  ) -> UpgradeStartupSelectionOutcome {
    do {
      if try isTargetDefault() {
        return .selected
      }
      return .selectionFailed(
        targetVolumeName: targetVolumeName, oldVolumeName: oldVolumeName,
        detail: "“\(targetVolumeName)” is not yet the default startup disk.")
    } catch {
      return .selectionFailed(
        targetVolumeName: targetVolumeName, oldVolumeName: oldVolumeName,
        detail: error.localizedDescription)
    }
  }

  /// Ensures the volume is remounted writable before updating startup-disk
  /// visibility metadata so a second-run handoff never fails with `EROFS`.
  static func prepareStartupDiskHandoff(
    remountWritable: () throws -> Void,
    showForStartupDisk: () throws -> Void
  ) throws {
    try remountWritable()
    try showForStartupDisk()
  }

  /// Runs AFTER enrollment commit and pending-file removal so a `bless` failure
  /// never wedges completion or leaves `installation.pending.json` behind.
  static func selectTargetStartupDisk(
    targetVolumeName: String,
    oldVolumeName: String,
    isTargetDefault: () throws -> Bool,
    selectTarget: () throws -> Void,
    log: (String) -> Void = { _ in }
  ) -> UpgradeStartupSelectionOutcome {
    (try? selectTargetStartupDisk(
      targetVolumeName: targetVolumeName, oldVolumeName: oldVolumeName,
      isTargetDefault: isTargetDefault, selectTarget: selectTarget,
      isPasswordError: { _ in false }, log: log))
      ?? .selectionFailed(
        targetVolumeName: targetVolumeName, oldVolumeName: oldVolumeName,
        detail: "Could not select “\(targetVolumeName)” as the default startup disk.")
  }

  static func selectTargetStartupDisk(
    targetVolumeName: String,
    oldVolumeName: String,
    isTargetDefault: () throws -> Bool,
    selectTarget: () throws -> Void,
    isPasswordError: (Error) -> Bool,
    log: (String) -> Void = { _ in }
  ) throws -> UpgradeStartupSelectionOutcome {
    if (try? isTargetDefault()) == true {
      log("Startup disk already set to “\(targetVolumeName)”.")
      return .selected
    }
    do {
      try selectTarget()
      guard try isTargetDefault() else {
        let detail = "“\(targetVolumeName)” was not confirmed as the default startup disk."
        log("Startup disk selection did not verify: \(detail)")
        return .selectionFailed(
          targetVolumeName: targetVolumeName, oldVolumeName: oldVolumeName, detail: detail)
      }
      log("Selected “\(targetVolumeName)” as the default startup disk.")
      return .selected
    } catch {
      if isPasswordError(error) { throw error }
      let detail = error.localizedDescription
      log("Could not select “\(targetVolumeName)” as the default startup disk: \(detail)")
      return .selectionFailed(
        targetVolumeName: targetVolumeName, oldVolumeName: oldVolumeName, detail: detail)
    }
  }
}

enum RecoveryOperationMode: Equatable {
  case freshInstall
  case upgrade(UpgradeConfiguration)

  var upgrade: UpgradeConfiguration? {
    if case .upgrade(let value) = self { return value }
    return nil
  }

  /// Fail-closed mode resolution: fresh installs have neither `operation` nor
  /// `upgrade-config.json`; upgrades require both and valid UUID matches.
  /// Missing, malformed, or conflicting files refuse without writing.
  static func resolve(config: InstallConfiguration, upgradeData: Data?) throws
    -> RecoveryOperationMode
  {
    switch config.operation {
    case nil:
      guard upgradeData == nil else {
        throw UpgradeConfigurationError.unexpectedUpgradeFile
      }
      return .freshInstall
    case "upgrade"?:
      guard let upgradeData else {
        throw UpgradeConfigurationError.missingOrInvalid
      }
      return .upgrade(try UpgradeConfiguration.decode(upgradeData, matching: config))
    default:
      throw UpgradeConfigurationError.missingOrInvalid
    }
  }
}
