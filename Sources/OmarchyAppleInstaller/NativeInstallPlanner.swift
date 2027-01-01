#if os(macOS)
  import Darwin
  import Foundation
  import IOKit

  public enum FirmwareVersionError: Error, Equatable, Sendable {
    case invalidVersionString
    case incomparableComponents
  }

  /// Exact Swift equivalent of upstream `asahi-installer`'s `util.split_ver`.
  public struct FirmwareVersionKey: Equatable, Sendable {
    public enum Component: Equatable, Sendable {
      case int(Int)
      case string(String)
    }

    public let components: [Component]

    public init(_ raw: String) throws {
      let delimiters = Set<Character>(["-", ",", ".", " "])
      var tokens = [String]()
      var current = ""
      for character in raw {
        if delimiters.contains(character) {
          tokens.append(current)
          current = ""
        } else {
          current.append(character)
        }
      }
      tokens.append(current)

      var parsed = tokens.map { token -> Component in
        if let integer = Int(token) {
          return .int(integer)
        }
        return .string(token)
      }

      if parsed.count > 3, parsed[parsed.count - 2] == .string("beta") {
        guard case .int(let major) = parsed[parsed.count - 3] else {
          throw FirmwareVersionError.incomparableComponents
        }
        parsed[parsed.count - 3] = .int(major - 1)
        parsed[parsed.count - 2] = .int(99)
      }
      components = parsed
    }

    public static func compare(
      _ lhs: FirmwareVersionKey,
      _ rhs: FirmwareVersionKey
    ) throws -> ComparisonResult {
      for (left, right) in zip(lhs.components, rhs.components) {
        switch (left, right) {
        case (.int(let a), .int(let b)):
          if a != b {
            return a < b ? .orderedAscending : .orderedDescending
          }
        case (.string(let a), .string(let b)):
          if a != b {
            return a.unicodeScalars.lexicographicallyPrecedes(b.unicodeScalars)
              ? .orderedAscending : .orderedDescending
          }
        default:
          throw FirmwareVersionError.incomparableComponents
        }
      }
      if lhs.components.count == rhs.components.count {
        return .orderedSame
      }
      return lhs.components.count < rhs.components.count
        ? .orderedAscending : .orderedDescending
    }
  }

  /// Platform hardware and firmware identity read from `IODeviceTree` and
  /// macOS/SFR version plists without spawning Python.
  public struct HostFirmwareProfile: Equatable, Sendable {
    public let deviceClass: String
    public let chipID: UInt32
    public let systemFirmwareVersion: String
    public let macOSVersion: String
    public let sfrRestoreVersion: String?
    public let boardID: UInt32?
    /// System Fallback Recovery `SystemVersion.plist` `ProductVersion`
    /// ("Main firmware version"), optional for backward compatibility.
    public let mainFirmwareVersion: String?

    public init(
      deviceClass: String,
      chipID: UInt32,
      systemFirmwareVersion: String,
      macOSVersion: String,
      sfrRestoreVersion: String?,
      boardID: UInt32? = nil,
      mainFirmwareVersion: String? = nil
    ) {
      self.deviceClass = deviceClass.lowercased()
      self.chipID = chipID
      self.systemFirmwareVersion = systemFirmwareVersion
      self.macOSVersion = macOSVersion
      self.sfrRestoreVersion = sfrRestoreVersion
      self.boardID = boardID
      self.mainFirmwareVersion = mainFirmwareVersion
    }

    /// Effective macOS version for firmware admission: the newer of the
    /// running macOS volume and `SFR/current/SystemVersion.plist`. A dual-boot
    /// Mac booted into macOS 15 whose Main firmware is already 27.3 satisfies
    /// a 27.2 entry's macOS floor.
    public var effectiveFirmwareMacOSVersion: String {
      guard let main = mainFirmwareVersion, !main.isEmpty else {
        return macOSVersion
      }
      guard !macOSVersion.isEmpty else {
        return main
      }
      if let mainKey = try? FirmwareVersionKey(main),
        let runningKey = try? FirmwareVersionKey(macOSVersion),
        let cmp = try? FirmwareVersionKey.compare(mainKey, runningKey),
        cmp != .orderedAscending
      {
        return main
      }
      return macOSVersion
    }

    /// Normalizes a device class (e.g. `"j314sap"`) to its contract device
    /// identifier (`"apple,j314s"`), matching `omarchy_contract.normalize_device_identifier`.
    public func normalizedDeviceIdentifier() throws -> String {
      let lowered = deviceClass.lowercased()
      let stripped = lowered.hasSuffix("ap") ? String(lowered.dropLast(2)) : lowered
      let identifier = "apple,\(stripped)"
      guard
        identifier.range(of: #"^apple,[a-z0-9]+$"#, options: .regularExpression) != nil
      else {
        throw NativePlanningError.invalidDeviceIdentifier(deviceClass)
      }
      return identifier
    }
  }

  public protocol HostFirmwareReading: Sendable {
    func read() throws -> HostFirmwareProfile
  }

  /// Reads Apple Silicon hardware/firmware identifiers directly via IOKit and
  /// local read-only system plists (zero subprocess spawns).
  public struct IOKitHostFirmwareReader: HostFirmwareReading {
    private let systemVersionPath: String
    private let sfrRestoreVersionPath: String
    private let sfrSystemVersionPath: String

    public init(
      systemVersionPath: String = "/System/Library/CoreServices/SystemVersion.plist",
      sfrRestoreVersionPath: String = "/System/Volumes/iSCPreboot/SFR/current/RestoreVersion.plist",
      sfrSystemVersionPath: String = "/System/Volumes/iSCPreboot/SFR/current/SystemVersion.plist"
    ) {
      self.systemVersionPath = systemVersionPath
      self.sfrRestoreVersionPath = sfrRestoreVersionPath
      self.sfrSystemVersionPath = sfrSystemVersionPath
    }

    public func read() throws -> HostFirmwareProfile {
      let root = IORegistryEntryFromPath(kIOMainPortDefault, "IODeviceTree:/")
      guard root != 0 else {
        throw AppleSiliconHostInspectionError.hardwarePropertyUnavailable("IODeviceTree:/")
      }
      defer { IOObjectRelease(root) }

      let chosen = IORegistryEntryFromPath(kIOMainPortDefault, "IODeviceTree:/chosen")
      guard chosen != 0 else {
        throw AppleSiliconHostInspectionError.hardwarePropertyUnavailable("IODeviceTree:/chosen")
      }
      defer { IOObjectRelease(chosen) }

      guard let compatibleData = copyDataProperty(root, key: "compatible"),
        let compatibleList = Self.parseNULTerminatedASCIIList(compatibleData),
        let deviceClass = compatibleList.first?.lowercased(),
        !deviceClass.isEmpty
      else {
        throw AppleSiliconHostInspectionError.invalidHardwareProperty("compatible")
      }

      guard let chipData = copyDataProperty(chosen, key: "chip-id"),
        let chipID = Self.parseChipID(chipData)
      else {
        throw AppleSiliconHostInspectionError.invalidHardwareProperty("chip-id")
      }

      guard let firmwareData = copyDataProperty(chosen, key: "system-firmware-version"),
        let systemFirmware = Self.parseNULTerminatedASCIIString(firmwareData),
        !systemFirmware.isEmpty
      else {
        throw AppleSiliconHostInspectionError.invalidHardwareProperty("system-firmware-version")
      }

      guard let macOSVersion = readPlistString(at: systemVersionPath, key: "ProductVersion"),
        !macOSVersion.isEmpty
      else {
        throw AppleSiliconHostInspectionError.hardwarePropertyUnavailable("SystemVersion.plist")
      }

      let boardID = copyDataProperty(chosen, key: "board-id").flatMap(Self.parseChipID)

      let sfrVersion = readPlistString(at: sfrRestoreVersionPath, key: "RestoreLongVersion")
      let mainFirmwareVersion = Self.readPlistStringNoFollow(
        at: sfrSystemVersionPath,
        key: "ProductVersion"
      )
      return HostFirmwareProfile(
        deviceClass: deviceClass,
        chipID: chipID,
        systemFirmwareVersion: systemFirmware,
        macOSVersion: macOSVersion,
        sfrRestoreVersion: sfrVersion,
        boardID: boardID,
        mainFirmwareVersion: mainFirmwareVersion
      )
    }

    /// Alignment-safe parser for the exact 4-byte little-endian `chip-id`
    /// property in `IODeviceTree:/chosen`.
    static func parseChipID(_ data: Data) -> UInt32? {
      guard data.count == 4 else { return nil }
      let start = data.startIndex
      let b0 = UInt32(data[start])
      let b1 = UInt32(data[data.index(after: start)])
      let b2 = UInt32(data[data.index(start, offsetBy: 2)])
      let b3 = UInt32(data[data.index(start, offsetBy: 3)])
      return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
    }

    /// Strict NUL-terminated ASCII list parser matching `.28/system.py:172-173`
    /// (`compatible`): requires NUL termination and validates every byte across
    /// every NUL-delimited element (never silently ignoring trailing garbage).
    static func parseNULTerminatedASCIIList(_ data: Data) -> [String]? {
      guard !data.isEmpty, data.last == 0 else { return nil }
      var end = data.endIndex
      while end > data.startIndex && data[data.index(before: end)] == 0 {
        end = data.index(before: end)
      }
      guard end > data.startIndex else { return nil }
      let trimmed = data[data.startIndex..<end]
      var elements = [String]()
      var sliceStart = trimmed.startIndex
      var cursor = trimmed.startIndex
      while cursor < trimmed.endIndex {
        if trimmed[cursor] == 0 {
          let segment = trimmed[sliceStart..<cursor]
          guard !segment.isEmpty,
            segment.allSatisfy({ $0 >= 0x20 && $0 < 0x7F }),
            let decoded = String(bytes: segment, encoding: .ascii)
          else {
            return nil
          }
          elements.append(decoded)
          cursor = trimmed.index(after: cursor)
          sliceStart = cursor
        } else {
          cursor = trimmed.index(after: cursor)
        }
      }
      let finalSegment = trimmed[sliceStart..<trimmed.endIndex]
      guard !finalSegment.isEmpty,
        finalSegment.allSatisfy({ $0 >= 0x20 && $0 < 0x7F }),
        let finalDecoded = String(bytes: finalSegment, encoding: .ascii)
      else {
        return nil
      }
      elements.append(finalDecoded)
      return elements
    }

    /// Strict NUL-terminated single ASCII string parser matching
    /// `.28/system.py:175-176` (`system-firmware-version`): requires NUL
    /// termination, rejects embedded NULs, and requires every byte to be
    /// printable ASCII.
    static func parseNULTerminatedASCIIString(_ data: Data) -> String? {
      guard !data.isEmpty, data.last == 0 else { return nil }
      var end = data.endIndex
      while end > data.startIndex && data[data.index(before: end)] == 0 {
        end = data.index(before: end)
      }
      guard end > data.startIndex else { return nil }
      let bytes = data[data.startIndex..<end]
      guard bytes.allSatisfy({ $0 >= 0x20 && $0 < 0x7F }) else {
        return nil
      }
      return String(bytes: bytes, encoding: .ascii)
    }

    private func copyDataProperty(_ entry: io_registry_entry_t, key: String) -> Data? {
      guard
        let unmanaged = IORegistryEntryCreateCFProperty(
          entry, key as CFString, kCFAllocatorDefault, 0
        )
      else {
        return nil
      }
      let value = unmanaged.takeRetainedValue()
      if let data = value as? Data {
        return data
      }
      if let string = value as? String {
        var bytes = Data(string.utf8)
        bytes.append(0)
        return bytes
      }
      return nil
    }

    private func readPlistString(at path: String, key: String) -> String? {
      guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)),
        let plist = try? PropertyListSerialization.propertyList(
          from: data, options: [], format: nil
        ) as? [String: Any],
        let value = plist[key] as? String
      else {
        return nil
      }
      return value
    }

    static func readPlistStringNoFollow(
      at path: String,
      key: String,
      maxBytes: Int = 65_536
    ) -> String? {
      let fd = Darwin.open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
      guard fd >= 0 else { return nil }
      defer { Darwin.close(fd) }
      var info = stat()
      guard fstat(fd, &info) == 0,
        (info.st_mode & S_IFMT) == S_IFREG,
        info.st_size > 0,
        info.st_size <= maxBytes
      else {
        return nil
      }
      let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
      guard let data = try? handle.read(upToCount: maxBytes + 1),
        data.count == Int(info.st_size),
        let plist = try? PropertyListSerialization.propertyList(
          from: data, options: [], format: nil
        ) as? [String: Any],
        let value = plist[key] as? String,
        !value.isEmpty
      else {
        return nil
      }
      return value
    }
  }

  public struct FirmwareDeviceEntry: Equatable, Sendable {
    public let minimumVersion: String
    public let expertOnly: Bool
    /// Fresh-install default floor when higher than `minimumVersion` (gated on
    /// payload `supported_fw` including that version).
    public let defaultMinimumVersion: String?
    /// Exact pinned build preferred for fresh installs when payload
    /// `supported_fw` admits that build's version.
    public let requiredDefaultBuild: String?

    public init(
      minimumVersion: String,
      expertOnly: Bool = false,
      defaultMinimumVersion: String? = nil,
      requiredDefaultBuild: String? = nil
    ) {
      self.minimumVersion = minimumVersion
      self.expertOnly = expertOnly
      self.defaultMinimumVersion = defaultMinimumVersion
      self.requiredDefaultBuild = requiredDefaultBuild
    }
  }

  public struct FirmwareIPSWEntry: Equatable, Sendable {
    public let version: String
    public let minimumMacOS: String
    public let minimumIBoot: String
    public let minimumSFR: String
    public let expertOnly: Bool
    public let devices: [String]?
    public let url: String
    public let pin: FirmwarePin?

    public init(
      version: String,
      minimumMacOS: String,
      minimumIBoot: String,
      minimumSFR: String,
      expertOnly: Bool = false,
      devices: [String]?,
      url: String,
      pin: FirmwarePin? = nil
    ) {
      self.version = version
      self.minimumMacOS = minimumMacOS
      self.minimumIBoot = minimumIBoot
      self.minimumSFR = minimumSFR
      self.expertOnly = expertOnly
      self.devices = devices
      self.url = url
      self.pin = pin
    }
  }

  /// Identifies which requirement a Mac missed when its macOS version is
  /// already at or above the release's target version.
  public struct FirmwareShortfall: Equatable, Sendable {
    public enum Check: String, Equatable, Sendable {
      case boot = "boot firmware"
      case macOS
      case recovery = "Recovery"
    }

    public let version: String
    public let check: Check
    public let detected: String
    public let required: String

    public init(version: String, check: Check, detected: String, required: String) {
      self.version = version
      self.check = check
      self.detected = detected
      self.required = required
    }

    public var summary: String {
      "macOS \(version) needs \(check.rawValue) \(required) or later; this Mac has \(detected)."
    }
  }

  public enum FirmwareEligibilityError: Error, Equatable, Sendable {
    case unsupportedDevice(String)
    case unreadableFirmwareVersion
    case noFittingFirmware
    case systemFirmwareOlderThanMacOS(String)
    case firmwareBelowRelease(FirmwareShortfall)
    case pinnedSourceMismatch(build: String)

    public var engineErrorMessage: String {
      switch self {
      case .unsupportedDevice(let device):
        return "unsupported device: \(device)"
      case .unreadableFirmwareVersion:
        return "system firmware version is unavailable"
      case .noFittingFirmware:
        return "no installation firmware fits this Mac"
      case .systemFirmwareOlderThanMacOS(let version):
        return "system firmware is older than macOS \(version)"
      case .firmwareBelowRelease(let shortfall):
        return shortfall.summary
      case .pinnedSourceMismatch(let build):
        return "restore image does not match pinned build \(build)"
      }
    }
  }

  /// Compiled-in Apple Silicon chip, board, and IPSW eligibility tables matching
  /// locked upstream `asahi-installer` + `Engine/patches/0001-omarchy-engine-runtime.patch`
  /// and `Engine/overlay/src/omarchy_firmware.py`.
  public struct FirmwareCatalog: Equatable, Sendable {
    public static let partAlignmentBytes: UInt64 = 1_048_576
    /// `align_down(psize("2.5GB"), 1MiB)` = 2,499,805,184 bytes.
    public static let defaultStubSizeBytes: UInt64 = 2_499_805_184
    /// `align_down(psize("6GB"), 1MiB)` = 5,999,951,872 bytes.
    public static let macOS26StubSizeBytes: UInt64 = 5_999_951_872
    public static let macOS26Threshold = "26.0"
    public static let qualifiedDefaultCap = "27.2"
    public static let minimumHostMacOSVersion = "13.5"

    /// Multi-firmware boards explicitly opted into macOS 27.2 as their default
    /// stub firmware when the image lists `"27.2"` in `supported_fw` (and, for
    /// boards in `MachOStage1Policy.boardsRequiringExplicit272Qualification`,
    /// explicitly qualifies `"27.2"` in `aura_macho_stage1`):
    /// - `j773gap` (M4 Mac mini): `t8132-j773g.dts` gates HDMI (`dcpext0`) and
    ///   rear USB-C DisplayPort (`dcpext1`) on the 27.2 OS firmware path; images
    ///   without `j773gap` 27.2 bootloader qualification and preserved-install
    ///   resets retain `26.6.2` (`25G83`).
    /// - `j815ap` (15-inch M5 MacBook Air).
    /// Boards with no non-27.2 IPSW at or above their hardware minimum always
    /// allow 27.2 without being listed here.
    public static let default272DeviceClasses: Set<String> = [
      "j773gap", "j815ap",
    ]

    /// Boards blocked from selecting macOS 27.2 in every mode (normal,
    /// relaxed, and expert), including `26B123`: the kernel can't drive the
    /// 14-core M3 Max's display and graphics on 27.2 yet.
    public static let forbidden272DeviceClasses: Set<String> = [
      "j514map", "j516map",
    ]

    public let chipMinimumVersions: [UInt32: String]
    public let devices: [String: FirmwareDeviceEntry]
    public let ipswVersions: [FirmwareIPSWEntry]
    public let defaultStubSizeBytes: UInt64
    public let macOS26StubSizeBytes: UInt64

    public init(
      chipMinimumVersions: [UInt32: String],
      devices: [String: FirmwareDeviceEntry],
      ipswVersions: [FirmwareIPSWEntry],
      defaultStubSizeBytes: UInt64 = Self.defaultStubSizeBytes,
      macOS26StubSizeBytes: UInt64 = Self.macOS26StubSizeBytes
    ) {
      self.chipMinimumVersions = chipMinimumVersions
      self.devices = devices
      self.ipswVersions = ipswVersions
      self.defaultStubSizeBytes = defaultStubSizeBytes
      self.macOS26StubSizeBytes = macOS26StubSizeBytes
    }

    public static let current = FirmwareCatalog(
      chipMinimumVersions: [
        0x8103: "11.0",  // T8103, M1
        0x6000: "12.0",  // T6000, M1 Pro
        0x6001: "12.0",  // T6001, M1 Max
        0x6002: "12.3",  // T6002, M1 Ultra
        0x8112: "12.4",  // T8112, M2
        0x6020: "13.1",  // T6020, M2 Pro
        0x6021: "13.1",  // T6021, M2 Max
        0x6022: "13.4",  // T6022, M2 Ultra
        0x8122: "14.8.3",  // T8122, M3
        0x6030: "14.8.3",  // T6030, M3 Pro
        0x6031: "14.8.3",  // T6031, M3 Max (16-core)
        0x6032: "15.3.2",  // T6032, M3 Ultra
        0x6034: "14.8.3",  // T6034, M3 Max (14-core)
        0x6040: "26.6",  // T6040, M4 Pro
        0x6041: "26.6",  // T6041, M4 Max
        0x6050: "27.2",  // T6050, M5 Pro/Max/Ultra
        0x8132: "26.6",  // T8132, M4
        0x8142: "26.5.1",  // T8142, M5
        0x8140: "26.6",  // T8140, A18 Pro
        0x8152: "27.0",  // T8152, M6
      ],
      devices: [
        // Downstream patched boards
        "j700ap": FirmwareDeviceEntry(
          minimumVersion: "26.6", requiredDefaultBuild: "26B123"),
        "j604ap": FirmwareDeviceEntry(
          minimumVersion: "26.6.2", requiredDefaultBuild: "26B123"),
        "j623ap": FirmwareDeviceEntry(
          minimumVersion: "26.6.2", requiredDefaultBuild: "26B123"),
        "j624ap": FirmwareDeviceEntry(
          minimumVersion: "26.6.2", requiredDefaultBuild: "26B123"),
        "j713ap": FirmwareDeviceEntry(
          minimumVersion: "26.6.2", requiredDefaultBuild: "26B123"),
        "j715ap": FirmwareDeviceEntry(
          minimumVersion: "26.6.2", requiredDefaultBuild: "26B123"),
        "j773gap": FirmwareDeviceEntry(
          minimumVersion: "26.6.2", defaultMinimumVersion: "27.2"),
        "j614sap": FirmwareDeviceEntry(
          minimumVersion: "26.6.2", requiredDefaultBuild: "26B123"),
        "j614cap": FirmwareDeviceEntry(
          minimumVersion: "26.6.2", requiredDefaultBuild: "26B123"),
        "j616sap": FirmwareDeviceEntry(
          minimumVersion: "26.6.2", defaultMinimumVersion: "27.2"),
        "j616cap": FirmwareDeviceEntry(
          minimumVersion: "26.6.2", defaultMinimumVersion: "27.2"),
        "j773sap": FirmwareDeviceEntry(
          minimumVersion: "26.6.2", requiredDefaultBuild: "26B123"),
        "j575cap": FirmwareDeviceEntry(
          minimumVersion: "26.6.2", requiredDefaultBuild: "26B123"),
        "j575dap": FirmwareDeviceEntry(
          minimumVersion: "15.3.2",
          defaultMinimumVersion: "26.6.2",
          requiredDefaultBuild: "26B123"
        ),
        "j704ap": FirmwareDeviceEntry(
          minimumVersion: "26.0.1", defaultMinimumVersion: "27.2"),
        "j714cap": FirmwareDeviceEntry(
          minimumVersion: "26.3.1", defaultMinimumVersion: "27.2"),
        "j714sap": FirmwareDeviceEntry(
          minimumVersion: "27.2", defaultMinimumVersion: "27.2"),
        "j716cap": FirmwareDeviceEntry(
          minimumVersion: "26.3.1", defaultMinimumVersion: "27.2"),
        "j716sap": FirmwareDeviceEntry(
          minimumVersion: "26.3.1", defaultMinimumVersion: "27.2"),
        "j775cap": FirmwareDeviceEntry(
          minimumVersion: "27.0", defaultMinimumVersion: "27.2"),
        "j775dap": FirmwareDeviceEntry(
          minimumVersion: "27.0", defaultMinimumVersion: "27.2"),
        "j804ap": FirmwareDeviceEntry(
          minimumVersion: "27.2", requiredDefaultBuild: "26B7124"),
        "j813ap": FirmwareDeviceEntry(
          minimumVersion: "26.3.1", defaultMinimumVersion: "27.2"),
        "j815ap": FirmwareDeviceEntry(
          minimumVersion: "26.5.1", defaultMinimumVersion: "27.2"),
        "j833ctap": FirmwareDeviceEntry(
          minimumVersion: "27.2", requiredDefaultBuild: "26B7124"),
        "j873gap": FirmwareDeviceEntry(
          minimumVersion: "27.0", defaultMinimumVersion: "27.2"),
        "j873sap": FirmwareDeviceEntry(
          minimumVersion: "27.0", defaultMinimumVersion: "27.2"),
        "k114cap": FirmwareDeviceEntry(
          minimumVersion: "27.2", requiredDefaultBuild: "26B8125"),
        "k114sap": FirmwareDeviceEntry(
          minimumVersion: "27.2", requiredDefaultBuild: "26B8125"),
        "k116cap": FirmwareDeviceEntry(
          minimumVersion: "27.2", requiredDefaultBuild: "26B8125"),
        "k116sap": FirmwareDeviceEntry(
          minimumVersion: "27.2", requiredDefaultBuild: "26B8125"),
        // Upstream M1 family
        "j274ap": FirmwareDeviceEntry(
          minimumVersion: "11.0", requiredDefaultBuild: "26B123"),
        "j293ap": FirmwareDeviceEntry(
          minimumVersion: "11.0", requiredDefaultBuild: "26B123"),
        "j313ap": FirmwareDeviceEntry(
          minimumVersion: "11.0", requiredDefaultBuild: "26B123"),
        "j456ap": FirmwareDeviceEntry(
          minimumVersion: "11.3", requiredDefaultBuild: "26B123"),
        "j457ap": FirmwareDeviceEntry(
          minimumVersion: "11.3", requiredDefaultBuild: "26B123"),
        "j314cap": FirmwareDeviceEntry(
          minimumVersion: "12.0", requiredDefaultBuild: "26B123"),
        "j314sap": FirmwareDeviceEntry(
          minimumVersion: "12.0", requiredDefaultBuild: "26B123"),
        "j316cap": FirmwareDeviceEntry(
          minimumVersion: "12.0", requiredDefaultBuild: "26B123"),
        "j316sap": FirmwareDeviceEntry(
          minimumVersion: "12.0", requiredDefaultBuild: "26B123"),
        "j375cap": FirmwareDeviceEntry(
          minimumVersion: "12.3", requiredDefaultBuild: "26B123"),
        "j375dap": FirmwareDeviceEntry(
          minimumVersion: "12.3", requiredDefaultBuild: "26B123"),
        // Upstream M2 family
        "j413ap": FirmwareDeviceEntry(
          minimumVersion: "12.4", defaultMinimumVersion: "27.2"),
        "j493ap": FirmwareDeviceEntry(
          minimumVersion: "12.4", defaultMinimumVersion: "27.2"),
        "j414cap": FirmwareDeviceEntry(
          minimumVersion: "13.2", requiredDefaultBuild: "26B123"),
        "j414sap": FirmwareDeviceEntry(
          minimumVersion: "13.2", requiredDefaultBuild: "26B123"),
        "j416cap": FirmwareDeviceEntry(
          minimumVersion: "13.2", requiredDefaultBuild: "26B123"),
        "j416sap": FirmwareDeviceEntry(
          minimumVersion: "13.2", requiredDefaultBuild: "26B123"),
        "j473ap": FirmwareDeviceEntry(
          minimumVersion: "13.2", defaultMinimumVersion: "27.2"),
        "j474sap": FirmwareDeviceEntry(
          minimumVersion: "13.2", requiredDefaultBuild: "26B123"),
        "j415ap": FirmwareDeviceEntry(
          minimumVersion: "13.4", defaultMinimumVersion: "27.2"),
        "j475cap": FirmwareDeviceEntry(
          minimumVersion: "13.4", requiredDefaultBuild: "26B123"),
        "j475dap": FirmwareDeviceEntry(
          minimumVersion: "13.4", requiredDefaultBuild: "26B123"),
        "j180dap": FirmwareDeviceEntry(
          minimumVersion: "13.4", requiredDefaultBuild: "26B123"),
        // Upstream M3 family
        "j433ap": FirmwareDeviceEntry(
          minimumVersion: "14.8.3", requiredDefaultBuild: "26B123"),
        "j434ap": FirmwareDeviceEntry(
          minimumVersion: "14.8.3", requiredDefaultBuild: "26B123"),
        "j504ap": FirmwareDeviceEntry(
          minimumVersion: "14.8.3", requiredDefaultBuild: "26B123"),
        "j613ap": FirmwareDeviceEntry(
          minimumVersion: "14.8.3", requiredDefaultBuild: "26B123"),
        "j615ap": FirmwareDeviceEntry(
          minimumVersion: "14.8.3", requiredDefaultBuild: "26B123"),
        "j514sap": FirmwareDeviceEntry(
          minimumVersion: "14.8.3", requiredDefaultBuild: "26B123"),
        "j514cap": FirmwareDeviceEntry(
          minimumVersion: "14.8.3", defaultMinimumVersion: "27.2"),
        "j514map": FirmwareDeviceEntry(minimumVersion: "14.8.3"),
        "j516sap": FirmwareDeviceEntry(
          minimumVersion: "14.8.3", defaultMinimumVersion: "27.2"),
        "j516cap": FirmwareDeviceEntry(
          minimumVersion: "14.8.3", defaultMinimumVersion: "27.2"),
        "j516map": FirmwareDeviceEntry(minimumVersion: "14.8.3"),
      ],
      // Preserves exact patched table order so `available.last` picks the exact
      // same default IPSW as Python `omarchy_firmware.default_ipsw`.
      ipswVersions: [
        FirmwareIPSWEntry(
          version: "26.6",
          minimumMacOS: "26.0",
          minimumIBoot: "mBoot-18000.161.9",
          minimumSFR: "25.7.72.0.0,0",
          devices: ["j700ap"],
          url:
            "https://updates.cdn-apple.com/2026SummerFCS/fullrestores/140-65618/10445B26-DE2C-43EC-9149-0A831602E74B/UniversalMac_26.6_25G72_Restore.ipsw"
        ),
        FirmwareIPSWEntry(
          version: "26.5.1",
          minimumMacOS: "26.0",
          minimumIBoot: "mBoot-18000.120.36",
          minimumSFR: "25.6.80.0.0,0",
          devices: ["j815ap"],
          url:
            "https://updates.cdn-apple.com/2026SpringFCS/fullrestores/122-88870/E47EBB85-45F2-4E3C-B9E7-6FF7868C2FBA/UniversalMac_26.5.1_25F80_Restore.ipsw"
        ),
        FirmwareIPSWEntry(
          version: "26.6.2",
          minimumMacOS: "26.0",
          minimumIBoot: "mBoot-18000.161.10",
          minimumSFR: "25.7.83.0.0,0",
          devices: [
            "j613ap", "j615ap", "j700ap",
            "j604ap", "j623ap", "j624ap", "j713ap", "j715ap", "j773gap",
            "j614sap", "j614cap", "j616sap", "j616cap", "j773sap", "j575cap",
            "j815ap",
          ],
          url:
            "https://updates.cdn-apple.com/2026SummerFCS/fullrestores/140-75212/A2A24B94-1FC1-45A3-93F7-C51B02AF1F4D/UniversalMac_26.6.2_25G83_Restore.ipsw"
        ),
        FirmwareIPSWEntry(
          version: "12.3.1",
          minimumMacOS: "12.1",
          minimumIBoot: "iBoot-7459.101.3",
          minimumSFR: "21.5.258.0.0,0",
          devices: nil,
          url:
            "https://updates.cdn-apple.com/2022SpringFCS/fullrestores/002-79219/851BEDF0-19DB-4040-B765-0F4089D1530D/UniversalMac_12.3.1_21E258_Restore.ipsw"
        ),
        FirmwareIPSWEntry(
          version: "12.3",
          minimumMacOS: "12.1",
          minimumIBoot: "iBoot-7459.101.2",
          minimumSFR: "21.5.230.0.0,0",
          devices: nil,
          url:
            "https://updates.cdn-apple.com/2022SpringFCS/fullrestores/071-08757/74A4F2A1-C747-43F9-A22A-C0AD5FB4ECB6/UniversalMac_12.3_21E230_Restore.ipsw"
        ),
        FirmwareIPSWEntry(
          version: "13.5",
          minimumMacOS: "13.0",
          minimumIBoot: "iBoot-8422.141.2",
          minimumSFR: "22.7.74.0.0,0",
          devices: nil,
          url:
            "https://updates.cdn-apple.com/2023SummerFCS/fullrestores/032-69606/D3E05CDF-E105-434C-A4A1-4E3DC7668DD0/UniversalMac_13.5_22G74_Restore.ipsw"
        ),
        FirmwareIPSWEntry(
          version: "14.8.3",
          minimumMacOS: "14.6",
          minimumIBoot: "iBoot-10151.140.19",
          minimumSFR: "23.10.220.0.0,0",
          devices: [
            "j433ap", "j434ap", "j504ap", "j613ap", "j615ap",
            "j514sap", "j514cap", "j514map", "j516sap", "j516cap", "j516map",
          ],
          url:
            "https://updates.cdn-apple.com/2025FallFCS/patches/089-71124/49AD260A-D47F-4B5E-A793-30446187196E/com_apple_MobileAsset_MacSoftwareUpdate/f6d1ac9149f6a06401ff87fae5b262c420bfc5f7.zip"
        ),
        FirmwareIPSWEntry(
          version: "27.2",
          minimumMacOS: "27.0",
          minimumIBoot: "mBoot-20457.1.29",
          minimumSFR: "26.2.124.7.0,0",
          devices: ["j804ap", "j833ctap"],
          url:
            "https://updates.cdn-apple.com/2026FallFCS/04f50f4e-1485-4efb-bd81-f3d743fdff4a/UniversalMac_27.2_26B7124_Restore.ipsw",
          pin: FirmwarePin(
            build: "26B7124",
            sourceBytes: 20_867_518_362,
            manifestSHA256:
              "sha256:dae2da742c988127b02cd5273c0ac070d89779bb738fb7331dfef5a9874fc6e3"
          )
        ),
        FirmwareIPSWEntry(
          version: "27.2",
          minimumMacOS: "27.0",
          minimumIBoot: "iBoot-13822.120.5",
          minimumSFR: "26.2.125.8.0,0",
          devices: ["k114cap", "k114sap", "k116cap", "k116sap"],
          url:
            "https://updates.cdn-apple.com/2026FallFCS/b83bb963-ebd8-4608-8b5d-fdc70cb24927/UniversalMac_27.2_26B8125_Restore.ipsw",
          pin: FirmwarePin(
            build: "26B8125",
            sourceBytes: 20_928_022_286,
            manifestSHA256:
              "sha256:9316576826c0fc69beb12b45fffa5657f003b63b4a9d44248634fc042cecd5a2"
          )
        ),
        FirmwareIPSWEntry(
          version: "27.2",
          minimumMacOS: "27.2",
          minimumIBoot: "mBoot-20457.41.3",
          minimumSFR: "26.2.123.0.0,0",
          devices: [
            "j180dap", "j274ap", "j293ap", "j313ap",
            "j314cap", "j314sap", "j316cap", "j316sap",
            "j375cap", "j375dap",
            "j413ap", "j414cap", "j414sap", "j415ap", "j416cap", "j416sap",
            "j433ap", "j434ap",
            "j456ap", "j457ap",
            "j473ap", "j474sap", "j475cap", "j475dap",
            "j493ap", "j504ap",
            "j514cap", "j514sap", "j516cap", "j516sap",
            "j575cap", "j575dap",
            "j604ap", "j613ap", "j614cap", "j614sap", "j615ap", "j616cap", "j616sap",
            "j623ap", "j624ap",
            "j700ap", "j704ap", "j713ap", "j714cap", "j714sap", "j715ap",
            "j716cap", "j716sap",
            "j773gap", "j773sap", "j775cap", "j775dap",
            "j813ap", "j815ap", "j873gap", "j873sap",
          ],
          url:
            "https://updates.cdn-apple.com/2026FallFCS/c9671975-52db-4fb5-9af2-00217169ba8d/UniversalMac_27.2_26B123_Restore.ipsw",
          pin: FirmwarePin(
            build: "26B123",
            sourceBytes: 25_595_669_503,
            manifestSHA256:
              "sha256:0fbfae04175cde81ef36d273aa280d39ffe5a54eacba8494b45a59daca462510"
          )
        ),
      ]
    )

    /// Exact Apple CDN URLs of compiled-in `.zip` OTA entries (macOS 14.8.3
    /// for M3 Macs), derived directly from `FirmwareCatalog.current`.
    public static let compiledOTAURLs: Set<String> = Set(
      current.ipswVersions.map(\.url).filter { $0.lowercased().hasSuffix(".zip") }
    )

    public func isSupported(
      host: HostFirmwareProfile,
      expert: Bool = false
    ) -> Bool {
      guard chipMinimumVersions[host.chipID] != nil,
        let device = devices[host.deviceClass.lowercased()]
      else {
        return false
      }
      return !device.expertOnly || expert
    }

    private func effectiveFloorMin(
      chipID: UInt32,
      device: FirmwareDeviceEntry
    ) -> FirmwareVersionKey? {
      guard let chipMin = try? FirmwareVersionKey(chipMinimumVersions[chipID] ?? "0"),
        let deviceMin = try? FirmwareVersionKey(device.minimumVersion),
        let cmp = try? FirmwareVersionKey.compare(chipMin, deviceMin)
      else {
        return nil
      }
      return cmp == .orderedDescending ? chipMin : deviceMin
    }

    private func allowsDefault272(
      for deviceClass: String,
      floorMin: FirmwareVersionKey
    ) -> Bool {
      let normalized = deviceClass.lowercased()
      if Self.forbidden272DeviceClasses.contains(normalized) {
        return false
      }
      if Self.default272DeviceClasses.contains(normalized) {
        return true
      }
      let hasNon272IPSW = ipswVersions.contains { ipsw in
        guard ipsw.version != Self.qualifiedDefaultCap,
          !ipsw.expertOnly,
          ipsw.devices?.contains(normalized) ?? true,
          let ipswKey = try? FirmwareVersionKey(ipsw.version),
          let cmp = try? FirmwareVersionKey.compare(ipswKey, floorMin)
        else {
          return false
        }
        return cmp != .orderedAscending
      }
      return !hasNon272IPSW
    }

    /// Returns whether this host is allowed to select macOS 27.2 as its default
    /// stub firmware when the image lists `"27.2"` in `supported_fw`.
    public func allowsDefault272(for host: HostFirmwareProfile) -> Bool {
      let normalized = host.deviceClass.lowercased()
      guard let device = devices[normalized],
        let floorMin = effectiveFloorMin(chipID: host.chipID, device: device)
      else {
        return false
      }
      return allowsDefault272(for: normalized, floorMin: floorMin)
    }

    /// Evaluates eligible and boot-compatible IPSWs. When `supportedFirmware`
    /// includes `"27.2"`, boards with no older eligible IPSW and boards listed
    /// in `default272DeviceClasses` select `"27.2"`; other multi-firmware
    /// boards stay on `13.5`/`14.8.3`/`26.6.2` in both normal and relaxed
    /// modes, and `forbidden272DeviceClasses` never select `"27.2"`.
    public func availableIPSWs(
      host: HostFirmwareProfile,
      supportedFirmware: [String]?,
      expert: Bool = false,
      enforceDefaultPolicy: Bool = true
    ) throws -> (minver: [FirmwareIPSWEntry], available: [FirmwareIPSWEntry]) {
      let deviceClass = host.deviceClass.lowercased()
      guard let device = devices[deviceClass] else {
        throw FirmwareEligibilityError.unsupportedDevice(deviceClass)
      }
      guard let sfrVersion = host.sfrRestoreVersion else {
        throw FirmwareEligibilityError.unreadableFirmwareVersion
      }
      let sysIBoot = try FirmwareVersionKey(host.systemFirmwareVersion)
      let sysMacOS = try FirmwareVersionKey(host.effectiveFirmwareMacOSVersion)
      let sysSFR = try FirmwareVersionKey(sfrVersion)
      let chipMin = try FirmwareVersionKey(chipMinimumVersions[host.chipID] ?? "0")
      let deviceMin = try FirmwareVersionKey(device.minimumVersion)
      var floorMin =
        try FirmwareVersionKey.compare(chipMin, deviceMin) == .orderedDescending
        ? chipMin : deviceMin

      let activeRequiredDefaultBuild: String?
      let activeDefaultCap: FirmwareVersionKey? =
        expert ? nil : try FirmwareVersionKey(Self.qualifiedDefaultCap)
      let payloadAllows272 = supportedFirmware?.contains(Self.qualifiedDefaultCap) == true
      let explicitlyAllows272 =
        payloadAllows272 && !Self.forbidden272DeviceClasses.contains(deviceClass)
        && (expert || allowsDefault272(for: deviceClass, floorMin: floorMin))
      if enforceDefaultPolicy && !expert {
        if let defaultMin = device.defaultMinimumVersion,
          (defaultMin == Self.qualifiedDefaultCap && explicitlyAllows272)
            || (defaultMin != Self.qualifiedDefaultCap
              && (supportedFirmware == nil || supportedFirmware?.contains(defaultMin) == true))
        {
          let defaultMinKey = try FirmwareVersionKey(defaultMin)
          if try FirmwareVersionKey.compare(defaultMinKey, floorMin) == .orderedDescending {
            floorMin = defaultMinKey
          }
        }
        if let required = device.requiredDefaultBuild,
          ipswVersions.contains(where: { entry in
            entry.pin?.build == required
              && !entry.expertOnly
              && (entry.devices?.contains(deviceClass) ?? true)
              && (entry.version == Self.qualifiedDefaultCap
                ? explicitlyAllows272
                : (supportedFirmware?.contains(entry.version) ?? true))
          })
        {
          activeRequiredDefaultBuild = required
        } else {
          activeRequiredDefaultBuild = nil
        }
      } else {
        activeRequiredDefaultBuild = nil
      }

      var minver = [FirmwareIPSWEntry]()
      for ipsw in ipswVersions {
        let ipswKey = try FirmwareVersionKey(ipsw.version)
        guard try FirmwareVersionKey.compare(ipswKey, floorMin) != .orderedAscending else {
          continue
        }
        if let activeDefaultCap,
          try FirmwareVersionKey.compare(ipswKey, activeDefaultCap) == .orderedDescending
        {
          continue
        }
        if ipsw.version == Self.qualifiedDefaultCap && !explicitlyAllows272 {
          continue
        }
        if let supportedFirmware, !supportedFirmware.contains(ipsw.version) {
          continue
        }
        if let allowedDevices = ipsw.devices, !allowedDevices.contains(deviceClass) {
          continue
        }
        if let activeRequiredDefaultBuild, ipsw.pin?.build != activeRequiredDefaultBuild {
          continue
        }
        minver.append(ipsw)
      }

      var available = [FirmwareIPSWEntry]()
      for ipsw in minver {
        let minIBoot = try FirmwareVersionKey(ipsw.minimumIBoot)
        let minMacOS = try FirmwareVersionKey(ipsw.minimumMacOS)
        let minSFR = try FirmwareVersionKey(ipsw.minimumSFR)
        if try FirmwareVersionKey.compare(minIBoot, sysIBoot) != .orderedDescending,
          try FirmwareVersionKey.compare(minMacOS, sysMacOS) != .orderedDescending,
          try FirmwareVersionKey.compare(minSFR, sysSFR) != .orderedDescending,
          !ipsw.expertOnly || expert
        {
          available.append(ipsw)
        }
      }

      return (minver, available)
    }

    /// Exact port of `omarchy_firmware.require_available`.
    public func requireAvailable(
      minver: [FirmwareIPSWEntry],
      available: [FirmwareIPSWEntry]
    ) throws {
      if !available.isEmpty {
        return
      }
      let usable = minver.filter { !$0.expertOnly }
      guard !usable.isEmpty else {
        throw FirmwareEligibilityError.noFittingFirmware
      }
      var lowest = usable[0]
      var lowestKey = try FirmwareVersionKey(lowest.version)
      for candidate in usable.dropFirst() {
        let key = try FirmwareVersionKey(candidate.version)
        if try FirmwareVersionKey.compare(key, lowestKey) == .orderedAscending {
          lowest = candidate
          lowestKey = key
        }
      }
      throw FirmwareEligibilityError.systemFirmwareOlderThanMacOS(lowest.version)
    }

    /// Host-aware variant that reports `firmwareBelowRelease` when the Mac's
    /// effective macOS version already meets the target entry's version but its
    /// boot firmware or Recovery (SFR) is short.
    public func requireAvailable(
      host: HostFirmwareProfile,
      minver: [FirmwareIPSWEntry],
      available: [FirmwareIPSWEntry]
    ) throws {
      if !available.isEmpty {
        return
      }
      let usable = minver.filter { !$0.expertOnly }
      guard !usable.isEmpty else {
        throw FirmwareEligibilityError.noFittingFirmware
      }
      let effectiveMacOS = host.effectiveFirmwareMacOSVersion
      if let sysIBoot = try? FirmwareVersionKey(host.systemFirmwareVersion),
        let sysMacOS = try? FirmwareVersionKey(effectiveMacOS),
        let sfrVersion = host.sfrRestoreVersion,
        let sysSFR = try? FirmwareVersionKey(sfrVersion)
      {
        var shortfall: FirmwareShortfall?
        for entry in usable {
          guard let minMacOS = try? FirmwareVersionKey(entry.minimumMacOS),
            let entryVersion = try? FirmwareVersionKey(entry.version),
            let minIBoot = try? FirmwareVersionKey(entry.minimumIBoot),
            let minSFR = try? FirmwareVersionKey(entry.minimumSFR)
          else {
            continue
          }
          let macOSOK = (try? FirmwareVersionKey.compare(minMacOS, sysMacOS)) != .orderedDescending
          let atOrAboveEntry =
            (try? FirmwareVersionKey.compare(sysMacOS, entryVersion)) != .orderedAscending
          let bootOK = (try? FirmwareVersionKey.compare(minIBoot, sysIBoot)) != .orderedDescending
          let sfrOK = (try? FirmwareVersionKey.compare(minSFR, sysSFR)) != .orderedDescending
          if macOSOK && atOrAboveEntry && (!bootOK || !sfrOK) {
            shortfall =
              bootOK
              ? FirmwareShortfall(
                version: entry.version,
                check: .recovery,
                detected: sfrVersion,
                required: entry.minimumSFR
              )
              : FirmwareShortfall(
                version: entry.version,
                check: .boot,
                detected: host.systemFirmwareVersion,
                required: entry.minimumIBoot
              )
          }
        }
        if let shortfall {
          throw FirmwareEligibilityError.firmwareBelowRelease(shortfall)
        }
      }
      try requireAvailable(minver: minver, available: available)
    }

    /// Exact port of `omarchy_firmware.default_ipsw`.
    public func defaultIPSW(
      host: HostFirmwareProfile,
      supportedFirmware: [String]?
    ) throws -> FirmwareIPSWEntry? {
      let (_, available) = try availableIPSWs(
        host: host,
        supportedFirmware: supportedFirmware,
        expert: false
      )
      return available.last
    }

    /// Firmware selection for preserved-install Reset: keeps the normal
    /// default policy when satisfied, and relaxes to the board's hardware
    /// minimum if a raised fresh-install default floor would refuse Reset.
    public func defaultIPSWForPreservedInstall(
      host: HostFirmwareProfile,
      supportedFirmware: [String]?
    ) throws -> FirmwareIPSWEntry? {
      let (minver, available) = try availableIPSWs(
        host: host,
        supportedFirmware: supportedFirmware,
        expert: false,
        enforceDefaultPolicy: true
      )
      if let selected = available.last {
        return selected
      }
      do {
        try requireAvailable(host: host, minver: minver, available: available)
      } catch FirmwareEligibilityError.systemFirmwareOlderThanMacOS,
        FirmwareEligibilityError.noFittingFirmware,
        FirmwareEligibilityError.firmwareBelowRelease
      {
        let (_, relaxedAvailable) = try availableIPSWs(
          host: host,
          supportedFirmware: supportedFirmware,
          expert: false,
          enforceDefaultPolicy: false
        )
        return relaxedAvailable.last
      }
      return nil
    }

    /// Exact port of `omarchy_firmware.stub_size`.
    public func stubSizeBytes(
      host: HostFirmwareProfile,
      supportedFirmware: [String]?
    ) -> UInt64 {
      let chipMin = chipMinimumVersions[host.chipID] ?? "0"
      if let chipMinKey = try? FirmwareVersionKey(chipMin),
        let threshold = try? FirmwareVersionKey(Self.macOS26Threshold),
        let comparison = try? FirmwareVersionKey.compare(chipMinKey, threshold),
        comparison != .orderedAscending
      {
        return macOS26StubSizeBytes
      }
      let ipsw = try? defaultIPSW(host: host, supportedFirmware: supportedFirmware)
      if let ipsw,
        let versionKey = try? FirmwareVersionKey(ipsw.version),
        let threshold = try? FirmwareVersionKey(Self.macOS26Threshold),
        let comparison = try? FirmwareVersionKey.compare(versionKey, threshold),
        comparison != .orderedAscending
      {
        return macOS26StubSizeBytes
      }
      return defaultStubSizeBytes
    }

    /// Narrowly applies a signed Schema-5 `ResolvedBoardHardwareProfile` within
    /// `CompiledHardwareCapabilityCeiling`:
    /// - Strictly constrained to ALREADY-COMPILED `devices` and
    ///   `chipMinimumVersions`: NEVER admits uncompiled boards/chips, NEVER
    ///   appends uncompiled IPSWs, NEVER widens an IPSW's device set, NEVER
    ///   lowers a compiled minimum version floor, and NEVER clears `expertOnly`.
    /// - May only tighten minimum macOS/iBoot/SFR floors or narrow compiled
    ///   IPSW eligibility for the resolved admitted board.
    public func applying(_ resolvedProfile: ResolvedBoardHardwareProfile?) -> FirmwareCatalog {
      guard let resolvedProfile else {
        return self
      }
      let normalizedID = resolvedProfile.deviceIdentifier.lowercased()
      guard normalizedID.hasPrefix("apple,"),
        normalizedID.range(of: #"^apple,[a-z0-9]+$"#, options: .regularExpression) != nil
      else {
        return self
      }
      let boardStem = String(normalizedID.dropFirst("apple,".count))
      let deviceClass = boardStem.hasSuffix("ap") ? boardStem : "\(boardStem)ap"

      // Compiled capability ceiling: remote catalog data can never admit a
      // board that is not already in the compiled catalog.
      guard let existingDevice = devices[deviceClass] else {
        return self
      }

      var mergedChips = chipMinimumVersions
      if let chip = resolvedProfile.chip,
        chip.chipIdentifier == resolvedProfile.profile.chipIdentifier,
        chip.chipIdentifier.hasPrefix("0x"),
        let chipID = UInt32(chip.chipIdentifier.dropFirst(2), radix: 16),
        let existingChipMin = mergedChips[chipID]
      {
        mergedChips[chipID] = Self.higherVersion(existingChipMin, chip.minMacOSVersion)
      }

      var mergedDevices = devices
      mergedDevices[deviceClass] = FirmwareDeviceEntry(
        minimumVersion: Self.higherVersion(
          existingDevice.minimumVersion,
          resolvedProfile.profile.minMacOSVersion
        ),
        expertOnly: existingDevice.expertOnly,
        defaultMinimumVersion: existingDevice.defaultMinimumVersion,
        requiredDefaultBuild: existingDevice.requiredDefaultBuild
      )

      var mergedIPSWs = ipswVersions
      if !resolvedProfile.ipsws.isEmpty {
        let allowedRemoteIPSWs = resolvedProfile.ipsws.filter { ipsw in
          guard CompiledHardwareCapabilityCeiling.isAllowedIPSWURL(ipsw.url) else {
            return false
          }
          if let declaredDevices = ipsw.deviceIdentifiers {
            return declaredDevices.contains(resolvedProfile.deviceIdentifier)
          }
          return true
        }
        // Only retain compiled IPSWs that also match an allowed remote IPSW
        // (strict narrowing, never adding uncompiled IPSWs, widening devices,
        // or weakening a compiled pin).
        mergedIPSWs = ipswVersions.compactMap { existing in
          guard
            let remote = allowedRemoteIPSWs.first(where: {
              $0.version == existing.version && $0.url.absoluteString == existing.url
            })
          else {
            return nil
          }
          if let remotePin = remote.pin, let existingPin = existing.pin, remotePin != existingPin {
            return nil
          }
          return FirmwareIPSWEntry(
            version: existing.version,
            minimumMacOS: Self.higherVersion(existing.minimumMacOS, remote.minMacOSVersion),
            minimumIBoot: Self.higherVersion(existing.minimumIBoot, remote.minIBootVersion),
            minimumSFR: Self.higherVersion(existing.minimumSFR, remote.minSFRVersion),
            expertOnly: existing.expertOnly || remote.expertOnly,
            devices: existing.devices,
            url: existing.url,
            pin: existing.pin ?? remote.pin
          )
        }
      }

      return FirmwareCatalog(
        chipMinimumVersions: mergedChips,
        devices: mergedDevices,
        ipswVersions: mergedIPSWs,
        defaultStubSizeBytes: defaultStubSizeBytes,
        macOS26StubSizeBytes: macOS26StubSizeBytes
      )
    }

    /// Validates that a signed Schema-5 `ResolvedBoardHardwareProfile` agrees
    /// with this compiled execution catalog on firmware eligibility, selected
    /// default IPSW (`available.last`), and stub size — preventing Python
    /// execution from installing an IPSW restricted by the signed profile or
    /// selecting a different stub size.
    public func validateSignedHardwareProfileCompatibility(
      host: HostFirmwareProfile,
      supportedFirmware: [String]?,
      signedHardwareProfile: ResolvedBoardHardwareProfile?,
      compiledAvailable: [FirmwareIPSWEntry]
    ) throws {
      guard let signedHardwareProfile else {
        return
      }
      let tightenedCatalog = applying(signedHardwareProfile)
      guard tightenedCatalog.isSupported(host: host, expert: false) else {
        throw FirmwareEligibilityError.unsupportedDevice(host.deviceClass)
      }
      let (profileMinver, profileAvailable) = try tightenedCatalog.availableIPSWs(
        host: host,
        supportedFirmware: supportedFirmware,
        expert: false
      )
      try tightenedCatalog.requireAvailable(
        host: host,
        minver: profileMinver,
        available: profileAvailable
      )
      let compiledStub = stubSizeBytes(
        host: host,
        supportedFirmware: supportedFirmware
      )
      let profileStub = tightenedCatalog.stubSizeBytes(
        host: host,
        supportedFirmware: supportedFirmware
      )
      guard compiledStub == profileStub else {
        throw NativePlanningError.signedProfileStubSizeDivergence(
          compiledBytes: compiledStub,
          profileBytes: profileStub
        )
      }
      guard let compiledDefault = compiledAvailable.last,
        let profileDefault = profileAvailable.last,
        compiledDefault.version == profileDefault.version,
        compiledDefault.url == profileDefault.url
      else {
        throw NativePlanningError.signedProfileFirmwareSelectionDivergence(
          compiledVersion: compiledAvailable.last?.version ?? "none",
          profileVersion: profileAvailable.last?.version ?? "none"
        )
      }
    }

    private static func higherVersion(_ lhs: String, _ rhs: String) -> String {
      guard let left = try? FirmwareVersionKey(lhs),
        let right = try? FirmwareVersionKey(rhs),
        let comparison = try? FirmwareVersionKey.compare(left, right)
      else {
        return lhs
      }
      return comparison == .orderedAscending ? rhs : lhs
    }
  }

  /// Parsed `installer_data.json` / staged catalog `metadata.json` for the
  /// unique `apple-silicon-full-os` target.
  public struct InstallerPayloadMetadata: Equatable, Sendable {
    public static let targetIdentifier = "apple-silicon-full-os"
    public static let maximumMetadataBytes = 65_536

    public struct PartitionSpec: Equatable, Sendable {
      public let name: String
      public let type: String
      public let sizeBytes: UInt64
      public let expand: Bool

      public init(name: String, type: String, sizeBytes: UInt64, expand: Bool = false) {
        self.name = name
        self.type = type
        self.sizeBytes = sizeBytes
        self.expand = expand
      }
    }

    public let defaultOSName: String
    public let supportedFirmware: [String]?
    public let partitions: [PartitionSpec]
    public let allowedDeviceClasses: [String]?
    public let excludedDeviceClasses: [String]
    public let auraMachOStage1: MachOStage1Policy?

    public init(
      defaultOSName: String,
      supportedFirmware: [String]?,
      partitions: [PartitionSpec],
      allowedDeviceClasses: [String]? = nil,
      excludedDeviceClasses: [String] = [],
      auraMachOStage1: MachOStage1Policy? = nil
    ) {
      self.defaultOSName = defaultOSName
      self.supportedFirmware = supportedFirmware
      self.partitions = partitions
      self.allowedDeviceClasses = allowedDeviceClasses
      self.excludedDeviceClasses = excludedDeviceClasses
      self.auraMachOStage1 = auraMachOStage1
    }

    /// Filters `"27.2"` out of `supportedFirmware` when `deviceClass` requires
    /// explicit `aura_macho_stage1` qualification (such as `j773gap`) and the
    /// image metadata omits or withholds that qualification.
    public func effectiveSupportedFirmware(for deviceClass: String) throws -> [String]? {
      guard let supportedFirmware else { return nil }
      if supportedFirmware.contains("27.2"),
        !(try MachOStage1Policy.allows272(deviceClass: deviceClass, policy: auraMachOStage1))
      {
        return supportedFirmware.filter { $0 != "27.2" }
      }
      return supportedFirmware
    }

    /// Enforces `omarchy_asahi.py:1598-1602` (`allowed_device_classes` /
    /// `excluded_device_classes`) using exact case-sensitive membership against
    /// the host device class.
    public func validateDeviceQualification(deviceClass: String) throws {
      let board = deviceClass.lowercased()
      if let allowed = allowedDeviceClasses, !allowed.contains(board) {
        throw NativePlanningError.imageNotQualifiedForDevice(board)
      }
      if excludedDeviceClasses.contains(board) {
        throw NativePlanningError.imageNotQualifiedForDevice(board)
      }
    }

    /// Matches `Engine/installer_data.json` bundled in the locked validation
    /// engine (used for Welcome inspection before any catalog is downloaded).
    public static let bundledDefault = InstallerPayloadMetadata(
      defaultOSName: "Omarchy",
      supportedFirmware: ["13.5", "14.8.3"],
      partitions: [
        PartitionSpec(name: "EFI", type: "EFI", sizeBytes: 524_288_000, expand: false),
        PartitionSpec(name: "Boot", type: "Linux", sizeBytes: 2_147_483_648, expand: false),
        PartitionSpec(name: "Root", type: "Linux", sizeBytes: 34_359_738_368, expand: true),
      ]
    )

    public var isExpandable: Bool {
      partitions.contains { $0.expand }
    }

    /// Matches upstream `OSInstaller.min_size`.
    public var minimumOSBytes: UInt64 {
      var sum: UInt64 = 0
      for partition in partitions {
        let aligned = Self.alignUp(
          partition.sizeBytes,
          alignment: FirmwareCatalog.partAlignmentBytes
        )
        let (next, overflow) = sum.addingReportingOverflow(aligned)
        sum = overflow ? UInt64.max : next
      }
      return sum
    }

    /// Matches upstream `OSInstaller.min_recommended_size`.
    public var recommendedOSBytes: UInt64 {
      guard isExpandable else { return minimumOSBytes }
      let (doubled, overflow) = minimumOSBytes.multipliedReportingOverflow(by: 2)
      return overflow ? UInt64.max : doubled
    }

    public static func load(from fileURL: URL) throws -> InstallerPayloadMetadata {
      let fd = Darwin.open(fileURL.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
      guard fd >= 0 else {
        throw NativePlanningError.invalidMetadata("unable to open metadata file")
      }
      defer { Darwin.close(fd) }
      var status = stat()
      guard fstat(fd, &status) == 0,
        (status.st_mode & S_IFMT) == S_IFREG,
        status.st_mode & 0o022 == 0,
        status.st_size > 0,
        status.st_size <= maximumMetadataBytes
      else {
        throw NativePlanningError.invalidMetadata("unsafe or oversized metadata file")
      }
      let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
      guard let data = try handle.read(upToCount: maximumMetadataBytes + 1),
        data.count == Int(status.st_size)
      else {
        throw NativePlanningError.invalidMetadata("short metadata read")
      }
      return try parse(data)
    }

    public static func parse(_ data: Data) throws -> InstallerPayloadMetadata {
      guard !data.isEmpty, data.count <= maximumMetadataBytes else {
        throw NativePlanningError.invalidMetadata("metadata is invalid")
      }
      guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
        Set(object.keys) == ["os_list"],
        let osList = object["os_list"] as? [[String: Any]]
      else {
        throw NativePlanningError.invalidMetadata("missing os_list")
      }
      let templates = osList.filter {
        ($0["omarchy_target"] as? String) == Self.targetIdentifier
      }
      guard templates.count == 1 else {
        throw NativePlanningError.invalidMetadata(
          "metadata must contain exactly one Omarchy Apple full-OS target"
        )
      }
      let template = templates[0]
      guard let defaultOSName = template["default_os_name"] as? String,
        !defaultOSName.isEmpty
      else {
        throw NativePlanningError.invalidMetadata("missing default_os_name")
      }
      let supportedFW: [String]?
      if let rawFW = template["supported_fw"], !(rawFW is NSNull) {
        guard let list = rawFW as? [String] else {
          throw NativePlanningError.invalidMetadata("invalid supported_fw")
        }
        supportedFW = list
      } else {
        supportedFW = nil
      }
      let allowedDeviceClasses: [String]?
      if let rawAllowed = template["allowed_device_classes"], !(rawAllowed is NSNull) {
        guard let list = rawAllowed as? [String] else {
          throw NativePlanningError.invalidMetadata("invalid allowed_device_classes")
        }
        allowedDeviceClasses = list
      } else {
        allowedDeviceClasses = nil
      }
      let excludedDeviceClasses: [String]
      if let rawExcluded = template["excluded_device_classes"], !(rawExcluded is NSNull) {
        guard let list = rawExcluded as? [String] else {
          throw NativePlanningError.invalidMetadata("invalid excluded_device_classes")
        }
        excludedDeviceClasses = list
      } else {
        excludedDeviceClasses = []
      }
      guard let rawPartitions = template["partitions"] as? [[String: Any]],
        !rawPartitions.isEmpty
      else {
        throw NativePlanningError.invalidMetadata("missing partitions")
      }
      let partitions: [PartitionSpec] = try rawPartitions.map { item in
        guard let name = item["name"] as? String,
          let type = item["type"] as? String,
          let rawSize = item["size"] as? String,
          let sizeBytes = Self.parseSize(rawSize),
          sizeBytes > 0
        else {
          throw NativePlanningError.invalidMetadata("invalid partition specification")
        }
        let expand = (item["expand"] as? Bool) ?? false
        return PartitionSpec(name: name, type: type, sizeBytes: sizeBytes, expand: expand)
      }
      let auraMachOStage1: MachOStage1Policy?
      do {
        auraMachOStage1 = try MachOStage1Policy.parse(from: template["aura_macho_stage1"])
      } catch {
        throw NativePlanningError.invalidMetadata("invalid aura_macho_stage1 contract")
      }
      return InstallerPayloadMetadata(
        defaultOSName: defaultOSName,
        supportedFirmware: supportedFW,
        partitions: partitions,
        allowedDeviceClasses: allowedDeviceClasses,
        excludedDeviceClasses: excludedDeviceClasses,
        auraMachOStage1: auraMachOStage1
      )
    }

    /// Exact port of upstream `util.psize`.
    public static func parseSize(_ raw: String) -> UInt64? {
      var normalized = raw.uppercased().replacingOccurrences(of: " ", with: "")
      guard !normalized.isEmpty else { return nil }
      var base: UInt64 = 1_000
      if normalized.count >= 2 {
        let secondLastIndex = normalized.index(normalized.endIndex, offsetBy: -2)
        if normalized[secondLastIndex] == "I" {
          base = 1_024
          normalized.remove(at: secondLastIndex)
        }
      }
      let suffixes: [(String, Int)] = [
        ("TB", 4), ("GB", 3), ("MB", 2), ("KB", 1), ("B", 0), ("", 0),
      ]
      for (suffix, power) in suffixes where normalized.hasSuffix(suffix) {
        let numeric = String(normalized.dropLast(suffix.count))
        guard !numeric.isEmpty else { return nil }
        if power == 0, let exact = UInt64(numeric) {
          return exact
        }
        guard let scalar = Double(numeric), scalar.isFinite, scalar >= 0 else {
          return nil
        }
        var multiplier: Double = 1
        for _ in 0..<power {
          multiplier *= Double(base)
        }
        let product = scalar * multiplier
        guard product.isFinite, product >= 0, product < Double(UInt64.max) else {
          return nil
        }
        return UInt64(product)
      }
      return nil
    }

    private static func alignUp(_ value: UInt64, alignment: UInt64) -> UInt64 {
      guard alignment > 0 else { return value }
      let remainder = value % alignment
      guard remainder != 0 else { return value }
      let (result, overflow) = value.addingReportingOverflow(alignment - remainder)
      return overflow ? UInt64.max : result
    }
  }

  public enum NativePlanningError: Error, Equatable, Sendable {
    case invalidDeviceIdentifier(String)
    case invalidMetadata(String)
    case topologyUnavailable
    case macOSVersionTooOld(minimum: String)
    case inconsistentResizeMetrics(String)
    case trappedMacOSContainer(partitionSizeBytes: UInt64, containerCeilingBytes: UInt64)
    case unsupportedDevice(String)
    case imageNotQualifiedForDevice(String)
    case unverifiedUnmountedOSContainer(partitionIdentifier: String)
    case unreadableOSContainerPermissionDenied(partitionIdentifier: String)
    case metadataDriftOnFallback(detail: String)
    case signedProfileStubSizeDivergence(compiledBytes: UInt64, profileBytes: UInt64)
    case signedProfileFirmwareSelectionDivergence(compiledVersion: String, profileVersion: String)
    case incompleteExistingInstall(String)
    case invalidPlanRequest(String)
  }

  /// Result of native Swift inspection, producing a schema-1 transcript that
  /// validates identically under both Swift `AppleInstallerTrustCore` and
  /// Python `omarchy_contract` / `omarchy_execution`.
  public struct NativeInspectionOutput: Equatable, Sendable {
    public let transcript: Data
    public let validated: ValidatedEngineTranscript
    public let stubSizeBytes: UInt64?
    public let recognition: StorageInstallRecognition?

    public init(
      transcript: Data,
      validated: ValidatedEngineTranscript,
      stubSizeBytes: UInt64?,
      recognition: StorageInstallRecognition?
    ) {
      self.transcript = transcript
      self.validated = validated
      self.stubSizeBytes = stubSizeBytes
      self.recognition = recognition
    }
  }

  /// Native Swift inspect & plan engine producing schema-1 transcripts and
  /// canonical `plan_digest`s that pass unchanged Python
  /// `omarchy_execution.admit_execution` verbatim.
  public struct NativeInstallPlanner: Sendable {
    public static let macOSRequiredFreeBytes: UInt64 = 38_000_000_000
    public static let nonOSRequiredFreeBytes: UInt64 = 1_000_000_000
    public static let resizeFreeHeadroomBytes: UInt64 = 500_000_000
    public static let edu128GBDiskThresholdBytes: UInt64 = 150 * 1024 * 1024 * 1024
    public static let requiredHumanSteps = [
      "enterOneTrueRecovery",
      "authenticateMachineOwner",
    ]
    public static let repairRequiredHumanSteps = ["authenticateMachineOwner"]

    public let firmwareCatalog: FirmwareCatalog
    public let signedHardwareProfile: ResolvedBoardHardwareProfile?
    public let partAlignmentBytes: UInt64

    public init(
      firmwareCatalog: FirmwareCatalog = .current,
      signedHardwareProfile: ResolvedBoardHardwareProfile? = nil,
      partAlignmentBytes: UInt64 = FirmwareCatalog.partAlignmentBytes
    ) {
      self.firmwareCatalog = firmwareCatalog
      self.signedHardwareProfile = signedHardwareProfile
      self.partAlignmentBytes = partAlignmentBytes
    }

    /// Maps native firmware and planning errors to the exact `EngineFailureNotice`
    /// reasons rendered by `PlainLanguage.engineFailure(_:technicalDetail:)`.
    public static func engineFailureNotice(for error: any Error) -> EngineFailureNotice? {
      if let shortfall = error as? MacOSFreeSpaceShortfall {
        return EngineFailureNotice(
          reason: .insufficientMacOSFreeSpace,
          exitStatus: 1,
          diskUnchanged: true,
          summary: shortfall.summary
        )
      }
      if let firmwareError = error as? FirmwareEligibilityError {
        switch firmwareError {
        case .systemFirmwareOlderThanMacOS(let version):
          return EngineFailureNotice(
            reason: .macOSUpdateRequired,
            exitStatus: 1,
            diskUnchanged: true,
            summary:
              "omarchy_firmware.FirmwareRequirementError: system firmware is older than macOS \(version)"
          )
        case .firmwareBelowRelease:
          return EngineFailureNotice(
            reason: .firmwareBelowRelease,
            exitStatus: 1,
            diskUnchanged: true,
            summary: firmwareError.engineErrorMessage
          )
        case .noFittingFirmware, .unreadableFirmwareVersion, .pinnedSourceMismatch:
          return EngineFailureNotice(
            reason: .unclassified,
            exitStatus: 1,
            diskUnchanged: true,
            summary:
              "omarchy_firmware.FirmwareRequirementError: \(firmwareError.engineErrorMessage)"
          )
        case .unsupportedDevice:
          return EngineFailureNotice(
            reason: .deviceUnsupported,
            exitStatus: 1,
            diskUnchanged: true,
            summary: "omarchy_execution.ExecutionAdmissionError: device is explicitly unsupported"
          )
        }
      }
      if let inspectionError = error as? AppleSiliconHostInspectionError,
        case .inconsistentResizeMetrics = inspectionError
      {
        return EngineFailureNotice(
          reason: .inconsistentMacOSResizeMetrics,
          exitStatus: 1,
          diskUnchanged: true,
          summary: "omarchy_planner.PlanningError: inconsistent macOS resize metrics"
        )
      }
      if let planningError = error as? NativePlanningError {
        switch planningError {
        case .inconsistentResizeMetrics:
          return EngineFailureNotice(
            reason: .inconsistentMacOSResizeMetrics,
            exitStatus: 1,
            diskUnchanged: true,
            summary: "omarchy_planner.PlanningError: inconsistent macOS resize metrics"
          )
        case .imageNotQualifiedForDevice:
          return EngineFailureNotice(
            reason: .unclassified,
            exitStatus: 1,
            diskUnchanged: true,
            summary: "omarchy_asahi.AsahiAdapterError: this image is not qualified for this Mac"
          )
        case .incompleteExistingInstall(let detail):
          return EngineFailureNotice(
            reason: .unclassified,
            exitStatus: 1,
            diskUnchanged: true,
            summary: detail
          )
        case .unreadableOSContainerPermissionDenied(let partitionIdentifier):
          return EngineFailureNotice(
            reason: .unclassified,
            exitStatus: 1,
            diskUnchanged: true,
            summary:
              "omarchy_planner.PlanningError: mounted APFS OS container \(partitionIdentifier) is not readable unprivileged"
          )
        case .unverifiedUnmountedOSContainer(let partitionIdentifier):
          return EngineFailureNotice(
            reason: .unclassified,
            exitStatus: 1,
            diskUnchanged: true,
            summary:
              "omarchy_planner.PlanningError: unmounted APFS OS container \(partitionIdentifier) could not be verified unprivileged"
          )
        case .metadataDriftOnFallback(let detail):
          return EngineFailureNotice(
            reason: .unclassified,
            exitStatus: 1,
            diskUnchanged: true,
            summary:
              "omarchy_planner.PlanningError: unmounted APFS volume fallback refused due to staged vs bundled metadata drift (\(detail))"
          )
        case .signedProfileStubSizeDivergence(let compiledBytes, let profileBytes):
          return EngineFailureNotice(
            reason: .unclassified,
            exitStatus: 1,
            diskUnchanged: true,
            summary:
              "omarchy_planner.PlanningError: signed hardware profile stub size (\(profileBytes)B) diverges from compiled execution engine (\(compiledBytes)B)"
          )
        case .signedProfileFirmwareSelectionDivergence(let compiledVersion, let profileVersion):
          return EngineFailureNotice(
            reason: .unclassified,
            exitStatus: 1,
            diskUnchanged: true,
            summary:
              "omarchy_planner.PlanningError: signed hardware profile firmware selection (\(profileVersion)) diverges from compiled execution engine (\(compiledVersion))"
          )
        default:
          return nil
        }
      }
      return nil
    }

    public func inspect(
      topology: StorageTopology?,
      firmware: HostFirmwareProfile,
      metadata: InstallerPayloadMetadata = .bundledDefault,
      requireFirmwareEligibility: Bool = false
    ) throws -> NativeInspectionOutput {
      let deviceIdentifier = try firmware.normalizedDeviceIdentifier()
      let supported = firmwareCatalog.isSupported(host: firmware, expert: false)

      let inspectionPayload = EngineInspectionMessage(
        deviceIdentifier: deviceIdentifier,
        support: supported ? "supported" : "unsupported"
      )
      let inspectionLine = try encodeEnvelope(
        sequence: 1,
        type: "inspection",
        payload: inspectionPayload
      )

      if !supported {
        let transcript = inspectionLine
        let validated = try AppleInstallerTrustCore().validateEngineTranscript(transcript)
        return NativeInspectionOutput(
          transcript: transcript,
          validated: validated,
          stubSizeBytes: nil,
          recognition: nil
        )
      }

      guard let hostMacOSKey = try? FirmwareVersionKey(firmware.macOSVersion),
        let minMacOSKey = try? FirmwareVersionKey(FirmwareCatalog.minimumHostMacOSVersion),
        let macOSComparison = try? FirmwareVersionKey.compare(hostMacOSKey, minMacOSKey),
        macOSComparison != .orderedAscending
      else {
        throw NativePlanningError.macOSVersionTooOld(
          minimum: FirmwareCatalog.minimumHostMacOSVersion
        )
      }

      let effectiveSupportedFW = try metadata.effectiveSupportedFirmware(
        for: firmware.deviceClass
      )
      if requireFirmwareEligibility {
        try metadata.validateDeviceQualification(deviceClass: firmware.deviceClass)
        let (minver, available) = try firmwareCatalog.availableIPSWs(
          host: firmware,
          supportedFirmware: effectiveSupportedFW,
          expert: false
        )
        try firmwareCatalog.requireAvailable(
          host: firmware,
          minver: minver,
          available: available
        )
        try firmwareCatalog.validateSignedHardwareProfileCompatibility(
          host: firmware,
          supportedFirmware: effectiveSupportedFW,
          signedHardwareProfile: signedHardwareProfile,
          compiledAvailable: available
        )
      }

      guard let topology else {
        throw NativePlanningError.topologyUnavailable
      }
      if topology.trappedContainerBytes > 0 {
        throw NativePlanningError.trappedMacOSContainer(
          partitionSizeBytes: topology.macOSPhysicalStoreSizeBytes,
          containerCeilingBytes: topology.macOSContainerCeilingBytes
        )
      }

      // Mounted secondary OS containers that fail with EACCES/EPERM cannot be
      // verified by unprivileged Python either (`.28/osenum.py:218-233` hits
      // the same PermissionError while root execution reads the file). Fail
      // closed directly without invoking unprivileged Python fallback.
      for partition in topology.partitions where partition.contentType == "Apple_APFS" {
        if let container = topology.container(forPhysicalStore: partition.identifier),
          container.osInstallations.contains(where: { $0.isUnreadablePermissionDenied })
        {
          throw NativePlanningError.unreadableOSContainerPermissionDenied(
            partitionIdentifier: partition.identifier
          )
        }
      }

      // Never guess stub/version for unmounted non-booted APFS OS containers:
      // root execution mounts them in `osenum.py`, so guessing could diverge
      // on `can_resize` and `layout_digest`.
      for partition in topology.partitions where partition.contentType == "Apple_APFS" {
        if let container = topology.container(forPhysicalStore: partition.identifier),
          container.osInstallations.contains(where: { $0.isUnmountedUnverified })
        {
          throw NativePlanningError.unverifiedUnmountedOSContainer(
            partitionIdentifier: partition.identifier
          )
        }
      }

      let stubSize = firmwareCatalog.stubSizeBytes(
        host: firmware,
        supportedFirmware: effectiveSupportedFW
      )
      let (floor, recommended) = try installBounds(stubSize: stubSize, metadata: metadata)
      let candidates = try collectCandidates(
        topology: topology,
        osLabel: metadata.defaultOSName,
        stubSize: stubSize,
        floor: floor,
        recommended: recommended
      )

      let provisionalInventory = EngineInventoryMessage(
        layoutDigest: "",
        systemStoreIdentifier: topology.diskIdentifier,
        candidates: candidates
      )
      let inventoryPayload = EngineInventoryMessage(
        layoutDigest: provisionalInventory.computedLayoutDigest,
        systemStoreIdentifier: topology.diskIdentifier,
        candidates: candidates
      )
      let inventoryLine = try encodeEnvelope(
        sequence: 2,
        type: "inventory",
        payload: inventoryPayload
      )

      var transcript = Data()
      transcript.append(inspectionLine)
      transcript.append(inventoryLine)

      let validated = try AppleInstallerTrustCore().validateEngineTranscript(transcript)
      return NativeInspectionOutput(
        transcript: transcript,
        validated: validated,
        stubSizeBytes: stubSize,
        recognition: topology.recognizeForInstall(osLabel: metadata.defaultOSName)
      )
    }

    public func plan(
      inspectionTranscript: Data,
      request: PinnedAsahiPlanRequest,
      identity: PinnedAsahiPlanIdentity,
      deviceIdentifier: String
    ) throws -> Data {
      let inspection = try AppleInstallerTrustCore().validateEngineTranscript(inspectionTranscript)
      guard inspection.deviceIdentifier == deviceIdentifier,
        inspection.support == .supported
      else {
        throw NativePlanningError.unsupportedDevice(deviceIdentifier)
      }
      guard let inventory = inspection.inventory else {
        throw NativePlanningError.invalidPlanRequest("inventory is required")
      }
      guard request.layoutDigest == inventory.layoutDigest else {
        throw NativePlanningError.invalidPlanRequest("layout digest mismatch")
      }
      guard request.requestedLengthBytes > 0,
        request.requestedLengthBytes % partAlignmentBytes == 0
      else {
        throw NativePlanningError.invalidPlanRequest(
          "requested length must be a positive aligned integer"
        )
      }

      let matches = inventory.candidates.filter {
        $0.kind == request.candidateKind && $0.sourceIdentifier == request.sourceIdentifier
      }
      guard matches.count == 1 else {
        throw NativePlanningError.invalidPlanRequest("candidate unavailable in inventory")
      }
      let candidate = matches[0]
      guard request.requestedLengthBytes >= candidate.minimumInstallBytes else {
        throw NativePlanningError.invalidPlanRequest("requested extent is too small")
      }

      let offsetBytes: UInt64
      let availableBytes: UInt64
      if ["free", "repair", "replace"].contains(candidate.kind) {
        offsetBytes = candidate.offsetBytes
        availableBytes = candidate.lengthBytes
      } else if candidate.kind == "resize" {
        guard candidate.lengthBytes >= candidate.minimumContainerBytes else {
          throw NativePlanningError.invalidPlanRequest("container has no shrinkable space")
        }
        availableBytes = candidate.lengthBytes - candidate.minimumContainerBytes
        let (candidateEnd, overflow) = candidate.offsetBytes.addingReportingOverflow(
          candidate.lengthBytes
        )
        guard !overflow, request.requestedLengthBytes <= candidateEnd else {
          throw NativePlanningError.invalidPlanRequest("candidate extent overflow")
        }
        offsetBytes = candidateEnd - request.requestedLengthBytes
      } else {
        throw NativePlanningError.invalidPlanRequest("unsupported candidate kind")
      }

      guard request.requestedLengthBytes <= availableBytes else {
        throw NativePlanningError.invalidPlanRequest("requested extent exceeds candidate")
      }
      if ["repair", "replace"].contains(candidate.kind),
        request.requestedLengthBytes != candidate.lengthBytes
      {
        throw NativePlanningError.invalidPlanRequest(
          "\(candidate.kind) requires the exact existing extent"
        )
      }

      let requiredSteps =
        candidate.kind == "repair"
        ? Self.repairRequiredHumanSteps
        : Self.requiredHumanSteps
      if candidate.kind == "repair" {
        guard identity.repairManifestDigest != nil else {
          throw NativePlanningError.invalidPlanRequest(
            "repair plan requires repair_manifest_digest")
        }
      } else {
        guard identity.repairManifestDigest == nil else {
          throw NativePlanningError.invalidPlanRequest(
            "non-repair plan must not carry repair_manifest_digest"
          )
        }
      }

      let provisionalPlan = EnginePlanMessage(
        planDigest: "",
        deviceIdentifier: deviceIdentifier,
        storeIdentifier: inventory.systemStoreIdentifier,
        layoutDigest: inventory.layoutDigest,
        candidateKind: candidate.kind,
        sourceIdentifier: candidate.sourceIdentifier,
        offsetBytes: offsetBytes,
        lengthBytes: request.requestedLengthBytes,
        engineVersion: identity.engineVersion,
        engineDigest: identity.engineDigest,
        metadataDigest: identity.metadataDigest,
        payloadDigest: identity.payloadDigest,
        repairManifestDigest: identity.repairManifestDigest,
        requiredHumanSteps: requiredSteps
      )
      let finalizedPlan = EnginePlanMessage(
        planDigest: provisionalPlan.computedPlanDigest,
        deviceIdentifier: provisionalPlan.deviceIdentifier,
        storeIdentifier: provisionalPlan.storeIdentifier,
        layoutDigest: provisionalPlan.layoutDigest,
        candidateKind: provisionalPlan.candidateKind,
        sourceIdentifier: provisionalPlan.sourceIdentifier,
        offsetBytes: provisionalPlan.offsetBytes,
        lengthBytes: provisionalPlan.lengthBytes,
        engineVersion: provisionalPlan.engineVersion,
        engineDigest: provisionalPlan.engineDigest,
        metadataDigest: provisionalPlan.metadataDigest,
        payloadDigest: provisionalPlan.payloadDigest,
        repairManifestDigest: provisionalPlan.repairManifestDigest,
        requiredHumanSteps: provisionalPlan.requiredHumanSteps
      )

      let inspectionPayload = EngineInspectionMessage(
        deviceIdentifier: inspection.deviceIdentifier,
        support: inspection.support.rawValue
      )
      let inventoryPayload = EngineInventoryMessage(
        layoutDigest: inventory.layoutDigest,
        systemStoreIdentifier: inventory.systemStoreIdentifier,
        candidates: inventory.candidates.map {
          EngineInstallCandidate(
            kind: $0.kind,
            sourceIdentifier: $0.sourceIdentifier,
            offsetBytes: $0.offsetBytes,
            lengthBytes: $0.lengthBytes,
            minimumInstallBytes: $0.minimumInstallBytes,
            minimumContainerBytes: $0.minimumContainerBytes,
            identityDigest: $0.identityDigest,
            recommendedInstallBytes: $0.recommendedInstallBytes,
            recommendedContainerBytes: $0.recommendedContainerBytes
          )
        }
      )

      var transcript = Data()
      transcript.append(
        try encodeEnvelope(sequence: 1, type: "inspection", payload: inspectionPayload))
      transcript.append(
        try encodeEnvelope(sequence: 2, type: "inventory", payload: inventoryPayload))
      transcript.append(try encodeEnvelope(sequence: 3, type: "plan", payload: finalizedPlan))

      _ = try AppleInstallerTrustCore().validateEngineTranscript(transcript)
      return transcript
    }

    /// Exact port of `omarchy_planner.replace_identity_digest`.
    public static func replaceIdentityDigest(
      members: [StoragePartition],
      osLabel: String,
      volumeGroupUUID: String
    ) -> String {
      var fields = ["omarchy.apple.replace-identity", "1", osLabel, volumeGroupUUID]
      for member in members {
        fields.append(contentsOf: [
          member.identifier,
          member.contentType,
          member.uuid,
          String(member.offsetBytes),
          String(member.sizeBytes),
        ])
      }
      return InstallerDigest.lengthPrefixedSHA256(fields).rawValue
    }

    private func installBounds(
      stubSize: UInt64,
      metadata: InstallerPayloadMetadata
    ) throws -> (floor: UInt64, recommended: UInt64) {
      let (recommended, recOverflow) = stubSize.addingReportingOverflow(metadata.recommendedOSBytes)
      let (rawFloor, floorOverflow) = stubSize.addingReportingOverflow(metadata.minimumOSBytes)
      guard !recOverflow, !floorOverflow, recommended > 0 else {
        throw NativePlanningError.invalidMetadata("install size bounds overflow")
      }
      let floor = (rawFloor > 0 && rawFloor <= recommended) ? rawFloor : recommended
      return (floor, recommended)
    }

    private func collectCandidates(
      topology: StorageTopology,
      osLabel: String,
      stubSize: UInt64,
      floor: UInt64,
      recommended: UInt64
    ) throws -> [EngineInstallCandidate] {
      var candidates = [EngineInstallCandidate]()
      let segments = topology.diskSegments

      if topology.isGPT {
        // 1. Free extents (`main.py:1077-1080` + `omarchy_planner.py:128-144`).
        for segment in segments {
          guard case .freeSpace(let afterIdentifier, let offsetBytes, let sizeBytes) = segment
          else {
            continue
          }
          guard sizeBytes >= firmwareCatalog.defaultStubSizeBytes else {
            continue
          }
          let length = alignDown(sizeBytes, alignment: partAlignmentBytes)
          guard length >= floor else {
            continue
          }
          candidates.append(
            EngineInstallCandidate(
              kind: "free",
              sourceIdentifier: afterIdentifier,
              offsetBytes: offsetBytes,
              lengthBytes: length,
              minimumInstallBytes: minimumThatFits(
                length: length, floor: floor, recommended: recommended
              ),
              minimumContainerBytes: 0,
              identityDigest: nil,
              recommendedInstallBytes: recommended,
              recommendedContainerBytes: 0
            )
          )
        }

        // 2. Resizable APFS containers (`main.py:779-806` + `omarchy_runtime.py:182-190` +
        //    `omarchy_planner.py:76-101,145-164`).
        let isEdu128GB = topology.diskSizeBytes < Self.edu128GBDiskThresholdBytes
        for partition in topology.partitions {
          guard partition.contentType == "Apple_APFS",
            let container = topology.container(forPhysicalStore: partition.identifier)
          else {
            continue
          }
          let hasAnyOS = container.osInstallations.contains { $0.version != nil }
          let hasNonStubOS = container.osInstallations.contains {
            $0.version != nil && !$0.isStub
          }
          let minFreeForCanResize =
            (hasAnyOS && !isEdu128GB)
            ? Self.macOSRequiredFreeBytes
            : Self.nonOSRequiredFreeBytes
          let canResize =
            container.capacityFreeBytes > minFreeForCanResize + Self.resizeFreeHeadroomBytes
          guard canResize || hasNonStubOS else {
            continue
          }
          guard let limits = container.resizeLimits else {
            throw NativePlanningError.inconsistentResizeMetrics(
              "missing resize limits for \(partition.identifier)"
            )
          }
          let minimumContainer = try resizeContainerMinimum(
            diskSizeBytes: topology.diskSizeBytes,
            partitionSizeBytes: partition.sizeBytes,
            totalBytes: container.capacityCeilingBytes,
            freeBytes: container.capacityFreeBytes,
            limits: limits
          )
          candidates.append(
            EngineInstallCandidate(
              kind: "resize",
              sourceIdentifier: partition.identifier,
              offsetBytes: partition.offsetBytes,
              lengthBytes: partition.sizeBytes,
              minimumInstallBytes: floor,
              minimumContainerBytes: minimumContainer,
              identityDigest: nil,
              recommendedInstallBytes: recommended,
              recommendedContainerBytes: minimumContainer
            )
          )
        }
      }

      // 3. Existing complete 4-partition Omarchy installs (`omarchy_planner.py:186-262`).
      for existing in topology.completeExistingInstalls(osLabel: osLabel) {
        let span = existing.absorbedEndOffsetBytes - existing.absorbedStartOffsetBytes
        let length = alignDown(span, alignment: partAlignmentBytes)
        guard length >= floor else {
          continue
        }
        let replaceMinimum = minimumThatFits(
          length: length, floor: floor, recommended: recommended
        )
        let identityDigest = Self.replaceIdentityDigest(
          members: existing.members,
          osLabel: existing.label,
          volumeGroupUUID: existing.volumeGroupUUID
        )
        candidates.append(
          EngineInstallCandidate(
            kind: "replace",
            sourceIdentifier: existing.stubPartition.identifier,
            offsetBytes: existing.absorbedStartOffsetBytes,
            lengthBytes: length,
            minimumInstallBytes: replaceMinimum,
            minimumContainerBytes: 0,
            identityDigest: identityDigest,
            recommendedInstallBytes: recommended,
            recommendedContainerBytes: 0
          )
        )
      }

      candidates.sort { left, right in
        if left.offsetBytes != right.offsetBytes {
          return left.offsetBytes < right.offsetBytes
        }
        return left.kind < right.kind
      }
      return candidates
    }

    /// Re-verifies secondary APFS OS containers immediately after an
    /// unprivileged Python fallback `inspect` completes. Fails closed if ANY
    /// secondary OS volume is now `.unreadablePermissionDenied` OR still
    /// remains `.unmountedUnverified` (regardless of free space, since a
    /// low-free-space unmounted non-stub macOS container still affects
    /// `canResize || hasNonStubOS` and Phase 3's `LiveMacGeometryObserver`
    /// requires every secondary APFS OS container to be verified-mounted).
    public static func validatePostFallbackTopology(
      _ postFallbackTopology: StorageTopology,
      inventory: ValidatedEngineInventory?
    ) throws {
      _ = inventory
      for partition in postFallbackTopology.partitions where partition.contentType == "Apple_APFS" {
        guard
          let container = postFallbackTopology.container(forPhysicalStore: partition.identifier)
        else {
          continue
        }
        if container.osInstallations.contains(where: { $0.isUnreadablePermissionDenied }) {
          throw NativePlanningError.unreadableOSContainerPermissionDenied(
            partitionIdentifier: partition.identifier
          )
        }
        if container.osInstallations.contains(where: { $0.isUnmountedUnverified }) {
          throw NativePlanningError.unverifiedUnmountedOSContainer(
            partitionIdentifier: partition.identifier
          )
        }
      }
    }

    /// Validates all APFS resize limits invariants shared by native planning
    /// and post-fallback candidate checks (`CurrentSize`, `ContainerCurrentSize`,
    /// `MinimumSizePreferred`, and `MinimumSizeNoGuard` bounds).
    static func validateResizeLimits(
      diskSizeBytes: UInt64,
      partitionSizeBytes: UInt64,
      totalBytes: UInt64,
      freeBytes: UInt64,
      limits: APFSResizeLimits,
      partAlignmentBytes: UInt64
    ) throws {
      let preferredMinimumBytes = limits.minimumPreferredSizeBytes
      // Match `omarchy_asahi.py:1885-1899`: validate `0 < noGuard <= totalBytes`
      // without rejecting `MinimumSizeNoGuard > MinimumSizePreferred`.
      let noGuardValid =
        limits.minimumNoGuardSizeBytes.map {
          $0 > 0 && $0 <= totalBytes
        } ?? true
      let currentValid = limits.currentSizeBytes.map { $0 == totalBytes } ?? true
      let containerCurrentValid = limits.containerCurrentSizeBytes.map { $0 == totalBytes } ?? true
      guard totalBytes > 0,
        totalBytes == partitionSizeBytes,
        totalBytes <= diskSizeBytes,
        freeBytes <= totalBytes,
        preferredMinimumBytes > 0,
        preferredMinimumBytes <= totalBytes,
        noGuardValid,
        currentValid,
        containerCurrentValid,
        partAlignmentBytes > 0
      else {
        throw NativePlanningError.inconsistentResizeMetrics("inconsistent macOS resize metrics")
      }
    }

    /// Computes per-container extra container-floor bytes when
    /// `MinimumSizeNoGuard > MinimumSizePreferred` so each resize candidate
    /// enforces its own `max(MinimumSizePreferred, MinimumSizeNoGuard)` shrink
    /// guard (`omarchy_asahi.py:1885-1899`) without penalizing sibling
    /// containers, while preserving exact `omarchy_planner.py` `layout_digest`
    /// parity. Validates full resize-limit invariants (`CurrentSize`,
    /// `ContainerCurrentSize`, `MinimumSizePreferred`, `MinimumSizeNoGuard`)
    /// on both native and Python-fallback paths and fails closed if any
    /// selectable resize candidate lacks probed `resizeLimits`.
    public func perContainerNoGuardAdditionalFloors(
      for topology: StorageTopology,
      inventory: ValidatedEngineInventory
    ) throws -> [String: UInt64] {
      var floors = [String: UInt64]()
      for candidate in inventory.candidates where candidate.kind == "resize" {
        guard
          let partition = topology.partitions.first(where: {
            $0.identifier == candidate.sourceIdentifier
          }),
          let container = topology.container(forPhysicalStore: candidate.sourceIdentifier),
          let limits = container.resizeLimits
        else {
          let shrinkable =
            candidate.lengthBytes > candidate.minimumContainerBytes
            ? candidate.lengthBytes - candidate.minimumContainerBytes : 0
          if shrinkable >= candidate.minimumInstallBytes {
            throw NativePlanningError.inconsistentResizeMetrics(
              "missing resize limits for \(candidate.sourceIdentifier)"
            )
          }
          floors[candidate.sourceIdentifier] = candidate.lengthBytes
          continue
        }
        guard partition.sizeBytes == candidate.lengthBytes else {
          throw NativePlanningError.inconsistentResizeMetrics(
            "partition size mismatch for \(candidate.sourceIdentifier)"
          )
        }
        try Self.validateResizeLimits(
          diskSizeBytes: topology.diskSizeBytes,
          partitionSizeBytes: partition.sizeBytes,
          totalBytes: container.capacityCeilingBytes,
          freeBytes: container.capacityFreeBytes,
          limits: limits,
          partAlignmentBytes: partAlignmentBytes
        )
        let effectiveMinimum = limits.effectiveMinimumSizeBytes
        let delta =
          effectiveMinimum > candidate.minimumContainerBytes
          ? effectiveMinimum - candidate.minimumContainerBytes : 0
        if delta > 0 {
          floors[candidate.sourceIdentifier] = delta
        }
      }
      return floors
    }

    /// Extra reserve bytes needed for a single container when
    /// `MinimumSizeNoGuard > MinimumSizePreferred`.
    public func noGuardAdditionalReserveBytes(
      for topology: StorageTopology,
      sourceIdentifier: String,
      plannedMinimumContainerBytes: UInt64
    ) -> UInt64 {
      guard let container = topology.container(forPhysicalStore: sourceIdentifier),
        let limits = container.resizeLimits
      else {
        return 0
      }
      let effectiveMinimum = limits.effectiveMinimumSizeBytes
      return effectiveMinimum > plannedMinimumContainerBytes
        ? effectiveMinimum - plannedMinimumContainerBytes : 0
    }

    private func resizeContainerMinimum(
      diskSizeBytes: UInt64,
      partitionSizeBytes: UInt64,
      totalBytes: UInt64,
      freeBytes: UInt64,
      limits: APFSResizeLimits
    ) throws -> UInt64 {
      try Self.validateResizeLimits(
        diskSizeBytes: diskSizeBytes,
        partitionSizeBytes: partitionSizeBytes,
        totalBytes: totalBytes,
        freeBytes: freeBytes,
        limits: limits,
        partAlignmentBytes: partAlignmentBytes
      )
      let preferredMinimumBytes = limits.minimumPreferredSizeBytes
      let used = totalBytes - freeBytes
      let (withReserve, reserveOverflow) = used.addingReportingOverflow(
        Self.macOSRequiredFreeBytes
      )
      guard !reserveOverflow else {
        throw NativePlanningError.inconsistentResizeMetrics("macOS resize floor overflow")
      }
      let remainder = withReserve % partAlignmentBytes
      let aligned: UInt64
      if remainder == 0 {
        aligned = withReserve
      } else {
        let (rounded, alignOverflow) = withReserve.addingReportingOverflow(
          partAlignmentBytes - remainder
        )
        guard !alignOverflow else {
          throw NativePlanningError.inconsistentResizeMetrics("macOS resize floor overflow")
        }
        aligned = rounded
      }
      return max(preferredMinimumBytes, aligned)
    }

    private func minimumThatFits(
      length: UInt64,
      floor: UInt64,
      recommended: UInt64
    ) -> UInt64 {
      length >= recommended ? recommended : floor
    }

    private func alignDown(_ value: UInt64, alignment: UInt64) -> UInt64 {
      guard alignment > 0 else { return value }
      return value - (value % alignment)
    }

    private struct EncodedEnvelope<Payload: Encodable>: Encodable {
      let schemaVersion = 1
      let sequence: UInt64
      let type: String
      let payload: Payload

      enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case sequence
        case type
        case payload
      }
    }

    private func encodeEnvelope<Payload: Encodable>(
      sequence: UInt64,
      type: String,
      payload: Payload
    ) throws -> Data {
      let encoder = JSONEncoder()
      encoder.keyEncodingStrategy = .convertToSnakeCase
      encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
      var data = try encoder.encode(
        EncodedEnvelope(sequence: sequence, type: type, payload: payload)
      )
      data.append(0x0A)
      return data
    }
  }
#endif
