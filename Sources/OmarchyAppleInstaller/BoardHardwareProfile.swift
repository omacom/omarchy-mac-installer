import Foundation

/// A single ISP camera sensor setfile descriptor declared in a signed catalog's
/// `hardwareProfiles` block.
public struct ISPSetfileDescriptor: Equatable, Sendable {
  public let sensorID: UInt32
  public let configVersion: UInt32
  public let fileNameTag: String
  public let sizeBytes: UInt32

  public init(
    sensorID: UInt32,
    configVersion: UInt32,
    fileNameTag: String,
    sizeBytes: UInt32
  ) {
    self.sensorID = sensorID
    self.configVersion = configVersion
    self.fileNameTag = fileNameTag
    self.sizeBytes = sizeBytes
  }
}

/// Pin identifying one exact Apple restore image by build number, full archive
/// byte length, and raw `BuildManifest.plist` SHA-256 digest (`sha256:<hex>`).
/// macOS 27.2 (`26B123`) and 27.2.1 (`26B131`) report the same iBoot version
/// while shipping different DCP and SEP firmware, so pinned entries verify all
/// three before mutating disk.
public struct FirmwarePin: Codable, Equatable, Sendable {
  public let build: String
  public let sourceBytes: UInt64
  public let manifestSHA256: String

  public init(build: String, sourceBytes: UInt64, manifestSHA256: String) {
    self.build = build
    self.sourceBytes = sourceBytes
    self.manifestSHA256 = manifestSHA256
  }

  public func isValid(for sourceURL: URL) -> Bool {
    guard !build.isEmpty,
      build.utf8.count <= 16,
      build.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) }),
      sourceBytes > 0,
      manifestSHA256.hasPrefix("sha256:")
    else {
      return false
    }
    let hex = manifestSHA256.dropFirst("sha256:".count)
    guard hex.count == 64,
      hex.allSatisfy({ $0.isASCII && ($0.isNumber || ("a"..."f").contains($0)) })
    else {
      return false
    }
    return sourceURL.lastPathComponent.hasSuffix("_\(build)_Restore.ipsw")
  }
}

/// An Apple IPSW entry declared in a signed catalog's `hardwareProfiles` block.
/// URLs are strictly restricted to Apple's compiled-in CDN host allowlist.
public struct IPSWDescriptor: Equatable, Sendable {
  public let version: String
  public let minMacOSVersion: String
  public let minIBootVersion: String
  public let minSFRVersion: String
  public let expertOnly: Bool
  public let deviceIdentifiers: [String]?
  public let url: URL
  public let pin: FirmwarePin?

  public init(
    version: String,
    minMacOSVersion: String,
    minIBootVersion: String,
    minSFRVersion: String,
    expertOnly: Bool,
    deviceIdentifiers: [String]?,
    url: URL,
    pin: FirmwarePin? = nil
  ) {
    self.version = version
    self.minMacOSVersion = minMacOSVersion
    self.minIBootVersion = minIBootVersion
    self.minSFRVersion = minSFRVersion
    self.expertOnly = expertOnly
    self.deviceIdentifiers = deviceIdentifiers
    self.url = url
    self.pin = pin
  }
}

/// Chip-level minimum macOS firmware floor declared in `hardwareProfiles.chips`.
public struct ChipHardwareProfile: Equatable, Sendable {
  public let chipIdentifier: String
  public let minMacOSVersion: String

  public init(chipIdentifier: String, minMacOSVersion: String) {
    self.chipIdentifier = chipIdentifier
    self.minMacOSVersion = minMacOSVersion
  }
}

/// Declarative per-board hardware metadata carried inside a signed Schema-5
/// catalog's optional `hardwareProfiles` block.
///
/// Remote catalog data may provide display names, firmware floors, allowlisted
/// camera daemon names, and ISP setfile descriptors, but can NEVER widen
/// compiled security ceilings (such as `bputil` custom boot arguments) or admit
/// an unqualified board outside `models`.
public struct BoardHardwareProfile: Equatable, Sendable {
  public let deviceIdentifier: String
  public let displayName: String
  public let chipIdentifier: String?
  public let minMacOSVersion: String
  public let cameraDaemons: [String]
  public let ispSetfiles: [ISPSetfileDescriptor]

  public init(
    deviceIdentifier: String,
    displayName: String,
    chipIdentifier: String? = nil,
    minMacOSVersion: String,
    cameraDaemons: [String] = [],
    ispSetfiles: [ISPSetfileDescriptor] = []
  ) {
    self.deviceIdentifier = deviceIdentifier
    self.displayName = displayName
    self.chipIdentifier = chipIdentifier
    self.minMacOSVersion = minMacOSVersion
    self.cameraDaemons = cameraDaemons
    self.ispSetfiles = ispSetfiles
  }
}

/// Validated `hardwareProfiles` section of a signed Schema-5 catalog.
public struct HardwareProfilesCatalog: Equatable, Sendable {
  public let chips: [String: ChipHardwareProfile]
  public let boards: [String: BoardHardwareProfile]
  public let ipsws: [IPSWDescriptor]

  public init(
    chips: [String: ChipHardwareProfile] = [:],
    boards: [String: BoardHardwareProfile] = [:],
    ipsws: [IPSWDescriptor] = []
  ) {
    self.chips = chips
    self.boards = boards
    self.ipsws = ipsws
  }
}

/// The resolved hardware profile for an admitted board after intersecting
/// signed remote hardware metadata with the compiled capability ceiling.
public struct ResolvedBoardHardwareProfile: Equatable, Sendable {
  public let deviceIdentifier: String
  public let profile: BoardHardwareProfile
  public let chip: ChipHardwareProfile?
  public let ipsws: [IPSWDescriptor]
  /// Strictly derived from `CompiledHardwareCapabilityCeiling`; remote catalog
  /// data can never enable custom `bputil` boot arguments for any board.
  public let allowsCustomBootArguments: Bool

  public init(
    deviceIdentifier: String,
    profile: BoardHardwareProfile,
    chip: ChipHardwareProfile?,
    ipsws: [IPSWDescriptor],
    allowsCustomBootArguments: Bool
  ) {
    self.deviceIdentifier = deviceIdentifier
    self.profile = profile
    self.chip = chip
    self.ipsws = ipsws
    self.allowsCustomBootArguments = allowsCustomBootArguments
  }
}

/// Compiled-in security ceiling governing remote `hardwareProfiles` catalog
/// data.
///
/// Remote signed catalogs operate strictly *inside* these bounds:
/// - `bputil` privilege flags (`allowCustomBootArguments`) are compiled-in per
///   board and never read from remote data; forbidden privilege keys in JSON
///   are rejected fail-closed.
/// - Hardware qualification (`AGENTS.md`) stays gated by `manifest.models`
///   admission and compiled engine/board support; a `hardwareProfiles.boards`
///   entry alone never admits a board.
/// - Camera daemon names and Apple IPSW hosts are bounded to compiled
///   allowlists.
public enum CompiledHardwareCapabilityCeiling {
  /// Boards compiled to permit custom `bputil` boot arguments (matching
  /// `omarchy_recovery.py`: MacBook Neo `apple,j700` only).
  public static let allowedCustomBootArgumentDevices: Set<String> = [
    "apple,j700"
  ]

  /// Recovery camera daemon basenames permitted for ISP extraction.
  public static let allowedCameraDaemons: Set<String> = [
    "appleh13camerad",
    "appleh16camerad",
  ]

  /// HTTPS hosts allowed for remote IPSW descriptors.
  public static let allowedIPSWHosts: Set<String> = [
    "updates.cdn-apple.com"
  ]

  /// Upper bound on any declared ISP setfile size (16 MiB).
  public static let maxISPSetfileSizeBytes: UInt32 = 16 * 1024 * 1024

  /// JSON property names that attempt to widen boot-policy privileges or
  /// bypass hardware qualification. Rejected fail-closed anywhere inside a
  /// catalog's model or hardware-profile objects.
  public static let forbiddenPrivilegeKeys: Set<String> = [
    "allowCustomBootArguments",
    "allowUnqualifiedBoard",
    "bootPolicyOverride",
    "bputilFlags",
    "bypassQualification",
    "customBootArguments",
    "enableDeveloperBoards",
    "securityPolicyOverride",
  ]

  public static func allowsCustomBootArguments(
    for deviceIdentifier: String
  ) -> Bool {
    allowedCustomBootArgumentDevices.contains(deviceIdentifier)
  }

  public static func isAllowedCameraDaemon(_ daemon: String) -> Bool {
    allowedCameraDaemons.contains(daemon)
  }

  public static func isAllowedIPSWURL(_ url: URL) -> Bool {
    guard url.scheme == "https",
      let host = url.host?.lowercased(),
      allowedIPSWHosts.contains(host),
      url.port == nil,
      url.user == nil,
      url.password == nil,
      url.query == nil,
      url.fragment == nil,
      !url.absoluteString.contains("%")
    else {
      return false
    }
    let pathComponents = url.path.split(separator: "/", omittingEmptySubsequences: false)
    guard !pathComponents.contains(".."),
      !pathComponents.contains("."),
      url.path.hasSuffix(".ipsw")
    else {
      return false
    }
    return true
  }

  /// Resolves a board's declarative hardware profile only if the signed
  /// catalog explicitly admits that board in `models`.
  public static func resolve(
    deviceIdentifier: String,
    in catalog: ValidatedSupportCatalog
  ) -> ResolvedBoardHardwareProfile? {
    guard case .admitted = catalog.admission(for: deviceIdentifier),
      let profiles = catalog.hardwareProfiles,
      let board = profiles.boards[deviceIdentifier]
    else {
      return nil
    }
    let chip = board.chipIdentifier.flatMap { profiles.chips[$0] }
    let matchingIPSWs = profiles.ipsws.filter { ipsw in
      guard let devices = ipsw.deviceIdentifiers else {
        return true
      }
      return devices.contains(deviceIdentifier)
    }
    return ResolvedBoardHardwareProfile(
      deviceIdentifier: deviceIdentifier,
      profile: board,
      chip: chip,
      ipsws: matchingIPSWs,
      allowsCustomBootArguments: allowsCustomBootArguments(for: deviceIdentifier)
    )
  }
}

enum HardwareProfileValidation {
  static func rejectForbiddenKeys(
    in keys: [AnyCodingKey],
    fieldPrefix: String
  ) throws {
    for key in keys.sorted(by: { $0.stringValue < $1.stringValue })
    where CompiledHardwareCapabilityCeiling.forbiddenPrivilegeKeys.contains(
      key.stringValue)
    {
      throw SupportCatalogError.invalidField("\(fieldPrefix).\(key.stringValue)")
    }
  }

  static func isChipIdentifier(_ value: String) -> Bool {
    guard value.hasPrefix("0x") else {
      return false
    }
    let digits = value.dropFirst(2)
    return (1...8).contains(digits.count)
      && digits.allSatisfy { character in
        character.isASCII && (character.isNumber || ("a"..."f").contains(character))
      }
  }

  static func isDottedNumericVersion(_ value: String) -> Bool {
    let components = value.split(separator: ".", omittingEmptySubsequences: false)
    guard (2...4).contains(components.count) else {
      return false
    }
    return components.allSatisfy { component in
      !component.isEmpty
        && component.allSatisfy(\.isASCII)
        && component.allSatisfy(\.isNumber)
        && (component == "0" || !component.hasPrefix("0"))
    }
  }

  static func isIBootVersion(_ value: String) -> Bool {
    let rest: Substring
    if value.hasPrefix("iBoot-") {
      rest = value.dropFirst(6)
    } else if value.hasPrefix("mBoot-") {
      rest = value.dropFirst(6)
    } else {
      return false
    }
    let components = rest.split(separator: ".", omittingEmptySubsequences: false)
    guard (2...4).contains(components.count) else {
      return false
    }
    return components.allSatisfy { component in
      !component.isEmpty && component.allSatisfy(\.isASCII) && component.allSatisfy(\.isNumber)
    }
  }

  static func isSFRVersion(_ value: String) -> Bool {
    let commaParts = value.split(separator: ",", omittingEmptySubsequences: false)
    guard (1...2).contains(commaParts.count) else {
      return false
    }
    let mainComponents = commaParts[0].split(separator: ".", omittingEmptySubsequences: false)
    guard (2...5).contains(mainComponents.count),
      mainComponents.allSatisfy({
        !$0.isEmpty && $0.allSatisfy(\.isASCII) && $0.allSatisfy(\.isNumber)
      })
    else {
      return false
    }
    if commaParts.count == 2 {
      let suffix = commaParts[1]
      return !suffix.isEmpty && suffix.allSatisfy(\.isASCII) && suffix.allSatisfy(\.isNumber)
    }
    return true
  }

  static func isDisplayName(_ value: String) -> Bool {
    guard !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
      (1...128).contains(value.utf8.count)
    else {
      return false
    }
    return value.utf8.allSatisfy { byte in byte >= 0x20 && byte != 0x7F }
  }

  static func isISPFileNameTag(_ value: String) -> Bool {
    (1...64).contains(value.utf8.count)
      && value.utf8.allSatisfy { byte in
        (byte >= 48 && byte <= 57)
          || (byte >= 65 && byte <= 90)
          || (byte >= 97 && byte <= 122)
          || byte == 95
      }
  }
}

struct AnyCodingKey: CodingKey {
  let stringValue: String
  let intValue: Int?

  init?(stringValue: String) {
    self.stringValue = stringValue
    self.intValue = nil
  }

  init?(intValue: Int) {
    self.stringValue = String(intValue)
    self.intValue = intValue
  }
}
