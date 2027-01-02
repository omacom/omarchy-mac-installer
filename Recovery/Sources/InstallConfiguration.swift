import Foundation

enum InstallConfigurationError: Error, LocalizedError {
  case invalid
  var errorDescription: String? {
    "This installer is missing valid configuration for its target volume. Run the first installation step again."
  }
}

struct InstallConfiguration: Decodable {
  let schema: Int
  let volumeName: String
  let systemUUID: String
  let groupUUID: String
  let prebootUUID: String
  let espUUID: String
  let bootMode: String
  let stage2Path: String
  let bootstrap: BootstrapAuthorization?
  let allowCustomBootArguments: Bool?
  let operation: String?

  /// Sidecar Stage 2 path on the shared ESP for firmware upgrades (e.g. T6034)
  /// so the existing startup area's `m1n1/boot.bin` stays untouched.
  /// Allowed ONLY when `operation == "upgrade"` and `bootMode == "macho-standard"`.
  static let upgradeSidecarStage2Path = "omarchy/upgrade-272/boot.bin"

  /// The boot mode the engine chose for this Mac's chip; decode() admits only these.
  var mode: AuraBootMode { AuraBootMode(rawValue: bootMode)! }

  static func decode(_ data: Data) throws -> InstallConfiguration {
    let keys: Set<String> = [
      "schema", "volumeName", "systemUUID", "groupUUID", "prebootUUID", "espUUID",
      "bootMode", "stage2Path", "bootstrap",
    ]
    guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
      Set(object.keys).subtracting(["allowCustomBootArguments", "operation"]) == keys
        && (object["allowCustomBootArguments"] == nil || object["allowCustomBootArguments"] is Bool)
        && (object["operation"] == nil || (object["operation"] as? String) == "upgrade")
    else { throw InstallConfigurationError.invalid }
    let config = try JSONDecoder().decode(Self.self, from: data)
    // Fresh installs accept only mode.espStage2Path (m1n1/boot.bin or m1n1/boot-ctxr.bin).
    // Upgrades with macho-standard may also load omarchy/upgrade-272/boot.bin on the shared ESP.
    guard config.schema == 2, let mode = AuraBootMode(rawValue: config.bootMode) else {
      throw InstallConfigurationError.invalid
    }
    let allowedStage2 =
      config.stage2Path == mode.espStage2Path
      || (config.operation == "upgrade" && mode == .standard
        && config.stage2Path == upgradeSidecarStage2Path)
    guard allowedStage2,
      !config.volumeName.isEmpty, config.volumeName.count <= 80,
      !config.volumeName.contains("/"),
      config.volumeName.unicodeScalars.allSatisfy({ !CharacterSet.controlCharacters.contains($0) })
    else { throw InstallConfigurationError.invalid }
    for identifier in [config.systemUUID, config.groupUUID, config.prebootUUID, config.espUUID] {
      guard let uuid = UUID(uuidString: identifier), uuid.uuidString == identifier,
        identifier != "00000000-0000-0000-0000-000000000000"
      else { throw InstallConfigurationError.invalid }
    }
    if let bootstrap = config.bootstrap {
      guard let values = object["bootstrap"] as? [String: Any],
        Set(values.keys) == ["mode", "sourceSystemUUID", "sourceGroupUUID", "ownerUUIDs"],
        bootstrap.sourceGroupUUID != config.groupUUID,
        bootstrap.sourceSystemUUID != config.systemUUID
      else { throw InstallConfigurationError.invalid }
      try bootstrap.validate()
    }
    return config
  }
}
