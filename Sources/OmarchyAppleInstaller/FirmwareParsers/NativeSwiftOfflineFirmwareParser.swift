#if os(macOS)
  import Darwin
  import Foundation

  // MARK: - Board Families, WLAN Acquisition State, Required Peripherals & Warnings

  public enum SwiftOfflineFirmwareBoardFamily: String, Codable, Equatable, Hashable, Sendable {
    case m1
    case m2
    case m3
    case m4
    case neo
    case unknown

    public static func infer(fromDeviceClass deviceClass: String) -> Self {
      let lower = deviceClass.lowercased()
      if lower == "j700ap" {
        return .neo
      }
      if lower.hasPrefix("j604") || lower.hasPrefix("j614") || lower.hasPrefix("j616")
        || lower.hasPrefix("j623") || lower.hasPrefix("j624") || lower.hasPrefix("j713")
        || lower.hasPrefix("j715") || lower.hasPrefix("j773") || lower.hasPrefix("j575c")
      {
        return .m4
      }
      if lower.hasPrefix("j433") || lower.hasPrefix("j434") || lower.hasPrefix("j504")
        || lower.hasPrefix("j514") || lower.hasPrefix("j516") || lower.hasPrefix("j575d")
        || lower.hasPrefix("j613") || lower.hasPrefix("j615")
      {
        return .m3
      }
      if lower.hasPrefix("j180") || lower.hasPrefix("j413") || lower.hasPrefix("j414")
        || lower.hasPrefix("j415") || lower.hasPrefix("j416") || lower.hasPrefix("j473")
        || lower.hasPrefix("j474") || lower.hasPrefix("j475") || lower.hasPrefix("j493")
      {
        return .m2
      }
      if lower.hasPrefix("j274") || lower.hasPrefix("j293") || lower.hasPrefix("j313")
        || lower.hasPrefix("j314") || lower.hasPrefix("j316") || lower.hasPrefix("j375")
        || lower.hasPrefix("j456") || lower.hasPrefix("j457")
      {
        return .m1
      }
      return .unknown
    }
  }

  /// Explicit 3-state representation of privileged `ioreg -a -r -p IODeviceTree -n wlan -d 1`
  /// acquisition so missing or failed WLAN evidence can never silently bypass Broadcom radio checks.
  public enum SwiftWLANAcquisitionState: Equatable, Sendable {
    /// Acquisition succeeded and returned `wlan` IORegistry plist bytes.
    case found(Data)
    /// Acquisition succeeded and verified the device tree has no `wlan` node.
    case verifiedEmpty
    /// Acquisition failed or omitted `wlan` evidence (fails closed on non-Neo Macs).
    case failed(String)
  }

  public enum SwiftNeoRequiredPeripheral: String, Codable, Equatable, Hashable, Sendable {
    case radio
    case touchID = "touch-id"
  }

  public struct SwiftOfflineFirmwareWarning: Equatable, Sendable {
    public enum Code: String, Equatable, Sendable {
      case installedMacOSWiFiUnreadable = "installed_macos_wifi_unreadable"
      case neoRadioOptionalUnavailable = "neo_radio_optional_unavailable"
      case neoWiFiPolicyOptionalUnavailable = "neo_wifi_policy_optional_unavailable"
      case neoTouchIDOptionalUnavailable = "neo_touch_id_optional_unavailable"
    }

    public let code: Code
    public let message: String

    public init(code: Code, message: String) {
      self.code = code
      self.message = message
    }
  }

  public enum NativeSwiftOfflineFirmwareError: Error, Equatable, Sendable {
    case invalidInputDescriptor(String)
    case wifiFirmwareFailed(String)
    case bluetoothFirmwareFailed(String)
    case multitouchFirmwareFailed(String)
    case cameraFirmwareFailed(String)
    case kernelFirmwareFailed(String)
    case neoALSCalibrationFailed(String)
    case neoRadioFirmwareFailed(String)
    case neoTouchIDFailed(String)
    case neoFirmwareIncomplete([String])
    case archiveEmissionFailed(String)
  }

  // MARK: - Pre-Acquired Symlink-Free Offline Input Descriptor

  /// Pre-acquired, bounded, strictly symlink-free input descriptor consumed by Adapter B
  /// (`NativeSwiftOfflineFirmwareParser`).
  ///
  /// Security invariants:
  /// - Contains ZERO live host probes, ZERO raw `/dev/rdisk` handles, and ZERO device-private
  ///   root-key inputs (`MSRk-*`).
  /// - All filesystem inputs are unconditionally required to be symlink-free; approved Wi-Fi
  ///   aliases from Recovery/macOS are carried solely as validated metadata dictionaries.
  /// - Non-Neo Macs fail closed unless `wlanAcquisition` explicitly supplies `.found(Data)`
  ///   or `.verifiedEmpty`.
  public struct SwiftOfflineFirmwareInputDescriptor: Equatable, Sendable {
    public let deviceClass: String
    public let boardFamily: SwiftOfflineFirmwareBoardFamily
    public let requiredNeoPeripherals: Set<SwiftNeoRequiredPeripheral>

    /// Pre-acquired symlink-free Recovery `usr/share/firmware` tree (`wifi/`, `bluetooth/`).
    public let recoveryFirmwareDirectory: URL
    /// Optional approved relative Wi-Fi aliases inside `recoveryFirmwareDirectory/wifi`
    /// (`relativeAliasPath -> relativeTargetPath`), carried as metadata rather than disk symlinks.
    public let recoveryWiFiAliases: [String: String]
    /// Optional pre-acquired symlink-free installed-macOS `/usr/share/firmware/wifi` tree.
    public let installedSystemWiFiDirectory: URL?
    /// Optional approved relative Wi-Fi aliases inside `installedSystemWiFiDirectory`.
    public let installedSystemWiFiAliases: [String: String]
    /// Optional pre-acquired symlink-free `fud_firmware/` directory (`j*/Multitouch.im4p`).
    public let fudFirmwareDirectory: URL?
    /// Optional pre-acquired symlink-free Recovery root containing `usr/sbin` and/or `usr/libexec` camera daemons.
    public let recoveryCameraRoot: URL?
    /// Optional pre-acquired symlink-free `kernelcache` IM4P/IMG4 file (or directory containing one).
    public let kernelcachePath: URL?

    /// Explicit 3-state result of pre-acquired `wlan` IORegistry lookup (ignored on `j700ap`).
    public let wlanAcquisition: SwiftWLANAcquisitionState
    /// Pre-acquired ALS IORegistry plist bytes (`als` on M1–M4; `exbright` on `j700ap`).
    public let alsIORegPlist: Data?
    /// Optional pre-acquired symlink-free factory-data directory containing ONLY allowlisted records
    /// (`HmCA*` on M1–M4; `seal-*`, `trustobject-*`, `BWC2-*` on Neo — never `MSRk-*`).
    public let factoryDataDirectory: URL?

    /// Optional pre-acquired symlink-free pinned 25G83 Neo radio root (`IZUBA/`, `usr/share/firmware/bluetooth/`).
    public let neoRadioRoot: URL?
    /// Pre-acquired `/chosen` IORegistry plist bytes for Neo Bluetooth address.
    public let neoChosenIORegPlist: Data?
    /// Pre-acquired `arm-io` IORegistry plist bytes for Neo built-in Touch ID (`spi2`) check.
    public let neoArmIOIORegPlist: Data?
    /// Pre-acquired bounded regular-file copy of the `Apple_APFS_ISC` container for Neo Mesa FSC2/FSCl carving.
    public let neoISCContainerPath: URL?

    /// Policy pin configuration (defaults to `.pinned25G83`; tests may pass `.unpinnedSynthetic`).
    public let policyPinConfiguration: SwiftMT7932PolicyPinConfiguration

    public init(
      deviceClass: String,
      boardFamily: SwiftOfflineFirmwareBoardFamily? = nil,
      requiredNeoPeripherals: Set<SwiftNeoRequiredPeripheral> = [],
      recoveryFirmwareDirectory: URL,
      recoveryWiFiAliases: [String: String] = [:],
      installedSystemWiFiDirectory: URL? = nil,
      installedSystemWiFiAliases: [String: String] = [:],
      fudFirmwareDirectory: URL? = nil,
      recoveryCameraRoot: URL? = nil,
      kernelcachePath: URL? = nil,
      wlanAcquisition: SwiftWLANAcquisitionState = .failed(
        "missing pre-acquired wlan IORegistry evidence"
      ),
      alsIORegPlist: Data? = nil,
      factoryDataDirectory: URL? = nil,
      neoRadioRoot: URL? = nil,
      neoChosenIORegPlist: Data? = nil,
      neoArmIOIORegPlist: Data? = nil,
      neoISCContainerPath: URL? = nil,
      policyPinConfiguration: SwiftMT7932PolicyPinConfiguration = .pinned25G83
    ) {
      self.deviceClass = deviceClass
      self.boardFamily =
        boardFamily ?? SwiftOfflineFirmwareBoardFamily.infer(fromDeviceClass: deviceClass)
      self.requiredNeoPeripherals = requiredNeoPeripherals
      self.recoveryFirmwareDirectory = recoveryFirmwareDirectory
      self.recoveryWiFiAliases = recoveryWiFiAliases
      self.installedSystemWiFiDirectory = installedSystemWiFiDirectory
      self.installedSystemWiFiAliases = installedSystemWiFiAliases
      self.fudFirmwareDirectory = fudFirmwareDirectory
      self.recoveryCameraRoot = recoveryCameraRoot
      self.kernelcachePath = kernelcachePath
      self.wlanAcquisition = wlanAcquisition
      self.alsIORegPlist = alsIORegPlist
      self.factoryDataDirectory = factoryDataDirectory
      self.neoRadioRoot = neoRadioRoot
      self.neoChosenIORegPlist = neoChosenIORegPlist
      self.neoArmIOIORegPlist = neoArmIOIORegPlist
      self.neoISCContainerPath = neoISCContainerPath
      self.policyPinConfiguration = policyPinConfiguration
    }

    public var isNeo: Bool {
      deviceClass == "j700ap"
    }

    public var machineShortName: String {
      deviceClass.hasSuffix("ap") ? String(deviceClass.dropLast(2)) : deviceClass
    }
  }

  public struct SwiftOfflineFirmwareParseResult: Equatable, Sendable {
    public let deviceClass: String
    public let boardFamily: SwiftOfflineFirmwareBoardFamily
    public let selectedWiFiSource: WiFiFirmwareSource
    public let broadcomBoard: String?
    public let outputs: SwiftFirmwareOutputArtifacts
    public let warnings: [SwiftOfflineFirmwareWarning]

    public init(
      deviceClass: String,
      boardFamily: SwiftOfflineFirmwareBoardFamily,
      selectedWiFiSource: WiFiFirmwareSource,
      broadcomBoard: String?,
      outputs: SwiftFirmwareOutputArtifacts,
      warnings: [SwiftOfflineFirmwareWarning]
    ) {
      self.deviceClass = deviceClass
      self.boardFamily = boardFamily
      self.selectedWiFiSource = selectedWiFiSource
      self.broadcomBoard = broadcomBoard
      self.outputs = outputs
      self.warnings = warnings
    }
  }

  // MARK: - Adapter B Orchestrator (Pure-Swift Offline Firmware Parser)

  /// Self-contained pure-Swift offline firmware parser (Adapter B) designed to plug
  /// cleanly behind Phase 5B's `OfflineFirmwareParsing` seam.
  ///
  /// Consumes pre-acquired bounded symlink-free inputs via FD-confined `openat`/`O_NOFOLLOW`,
  /// runs the target board's collectors (`M1`, `M2`, `M3`, `M4`/`J715`, `Neo`/`J700`),
  /// enforces exact required-vs-optional peripheral contracts, and transactionally publishes
  /// the exact 5-artifact output contract into a private `0700` output directory.
  public struct NativeSwiftOfflineFirmwareParser: Sendable {
    public static let maxFallbackTraversalDepth = 32
    public static let maxFallbackTraversalEntries = 50_000
    public static let maxFallbackTotalBytes = SwiftFirmwareArchiveBuilder.defaultMaxFallbackBytes

    private let fileReader: any SwiftFirmwareFileReading

    public init(fileReader: any SwiftFirmwareFileReading = SwiftConfinedFileReader()) {
      self.fileReader = fileReader
    }

    public func parse(
      input: SwiftOfflineFirmwareInputDescriptor,
      outputDirectory: URL
    ) throws -> SwiftOfflineFirmwareParseResult {
      try validateDescriptor(input)

      var builder = SwiftFirmwareArchiveBuilder()
      var warnings: [SwiftOfflineFirmwareWarning] = []
      var fallbackEntries: [SwiftFallbackArchiveEntry] = []

      // 1. Wi-Fi (Recovery + optional installed-macOS fallback per omarchy_wifi.py)
      let recoveryWiFiDir = input.recoveryFirmwareDirectory.appendingPathComponent(
        "wifi", isDirectory: true)
      let recoveryWiFiFiles: [(String, SwiftFirmwareFile)]
      do {
        recoveryWiFiFiles = try SwiftWiFiFirmwareParser.collect(
          from: recoveryWiFiDir,
          skipUpstreamC2: false,
          aliases: input.recoveryWiFiAliases,
          reader: fileReader
        )
      } catch {
        throw NativeSwiftOfflineFirmwareError.wifiFirmwareFailed(
          "Recovery Wi-Fi firmware collection failed: \(error)"
        )
      }
      let recoveryWiFiMap = try uniqueFirmwareDataMap(
        recoveryWiFiFiles,
        duplicateError: {
          NativeSwiftOfflineFirmwareError.wifiFirmwareFailed(
            "duplicate normalized Recovery Wi-Fi path: \($0)"
          )
        }
      )

      var broadcomBoard: String?
      var wifiSources: [[String: Data]] = [recoveryWiFiMap]
      var selectedWiFiFiles = recoveryWiFiFiles
      var selectedWiFiMap = recoveryWiFiMap
      var selectedWiFiSource: WiFiFirmwareSource = .recovery

      if !input.isNeo {
        switch input.wlanAcquisition {
        case .failed(let reason):
          throw NativeSwiftOfflineFirmwareError.wifiFirmwareFailed(
            "\(input.machineShortName): cannot read the device tree's wlan node: \(reason)"
          )
        case .verifiedEmpty:
          broadcomBoard = nil
        case .found(let wlanPlist):
          do {
            broadcomBoard = try SwiftWiFiFirmwareParser.parseBroadcomBoard(
              fromIORegPlist: wlanPlist)
          } catch {
            throw NativeSwiftOfflineFirmwareError.wifiFirmwareFailed(
              "\(input.machineShortName): \(error)"
            )
          }
        }

        if let board = broadcomBoard, let systemWiFiDir = input.installedSystemWiFiDirectory {
          do {
            let systemFiles = try SwiftWiFiFirmwareParser.collect(
              from: systemWiFiDir,
              skipUpstreamC2: false,
              aliases: input.installedSystemWiFiAliases,
              reader: fileReader
            )
            let systemMap = try uniqueFirmwareDataMap(
              systemFiles,
              duplicateError: {
                NativeSwiftOfflineFirmwareError.wifiFirmwareFailed(
                  "duplicate normalized system Wi-Fi path: \($0)"
                )
              }
            )
            wifiSources.append(systemMap)
            if SwiftWiFiFirmwareParser.selectWiFiSource(
              board: board,
              system: systemMap,
              recovery: recoveryWiFiMap
            ) == .system {
              selectedWiFiFiles = systemFiles
              selectedWiFiMap = systemMap
              selectedWiFiSource = .system
            }
          } catch {
            warnings.append(
              SwiftOfflineFirmwareWarning(
                code: .installedMacOSWiFiUnreadable,
                message: "Installed macOS Wi-Fi firmware unreadable: \(error)"
              )
            )
          }
        }
      }

      try addToBuilder(&builder, files: selectedWiFiFiles)

      // 2. Bluetooth (Recovery)
      let recoveryBTDir = input.recoveryFirmwareDirectory.appendingPathComponent(
        "bluetooth", isDirectory: true)
      let bluetoothFiles: [(String, SwiftFirmwareFile)]
      do {
        bluetoothFiles = try SwiftBluetoothFirmwareParser.collect(
          from: recoveryBTDir,
          reader: fileReader
        )
      } catch {
        throw NativeSwiftOfflineFirmwareError.bluetoothFirmwareFailed(
          "Bluetooth firmware collection failed: \(error)"
        )
      }
      let bluetoothMap = try uniqueFirmwareDataMap(
        bluetoothFiles,
        duplicateError: {
          NativeSwiftOfflineFirmwareError.bluetoothFirmwareFailed(
            "duplicate normalized Bluetooth path: \($0)"
          )
        }
      )
      try addToBuilder(&builder, files: bluetoothFiles)

      // 3. Broadcom radio requirement enforcement (omarchy_wifi.Radios.require)
      if !input.isNeo {
        do {
          try SwiftWiFiFirmwareParser.validateBroadcomRadios(
            machine: input.machineShortName,
            board: broadcomBoard,
            sources: wifiSources,
            selectedWiFi: selectedWiFiMap,
            bluetooth: bluetoothMap
          )
        } catch {
          throw NativeSwiftOfflineFirmwareError.wifiFirmwareFailed(
            "Wi-Fi firmware collection failed: \(error)"
          )
        }
      }

      // 4. Multitouch (fud_firmware, including C1FD, C1FE Neo trackpad, and C1FB Touch Bar)
      if let fudDir = input.fudFirmwareDirectory {
        let multitouchFiles: [(String, SwiftFirmwareFile)]
        do {
          multitouchFiles = try SwiftMultitouchFirmwareParser.collect(
            from: fudDir,
            reader: fileReader
          )
        } catch {
          throw NativeSwiftOfflineFirmwareError.multitouchFirmwareFailed(
            "Multitouch firmware collection failed: \(error)"
          )
        }
        try addToBuilder(&builder, files: multitouchFiles)
      }

      // 5. ISP Camera (all boards: appleh13camerad + appleh16camerad across usr/sbin + usr/libexec,
      //    with Phase 0 IMX958 2224_01XX / 2226_02XX and IMX558 1925_03XX decoupled from j700ap!)
      var foundCameraDaemons: [SwiftISPDaemonArtifact] = []
      if let cameraRoot = input.recoveryCameraRoot {
        let ispFiles: [(String, SwiftFirmwareFile)]
        do {
          ispFiles = try SwiftISPFirmwareParser.collect(from: cameraRoot, reader: fileReader)
          foundCameraDaemons = try SwiftISPFirmwareParser.collectDaemons(
            recoveryRoot: cameraRoot,
            reader: fileReader
          )
        } catch {
          throw NativeSwiftOfflineFirmwareError.cameraFirmwareFailed(
            "Camera firmware collection failed: \(error)"
          )
        }
        if input.isNeo {
          let collectedNames = Set(ispFiles.map(\.0))
          let requiredISP = Set(
            SwiftISPFirmwareParser.neoRequiredSensors.map { "apple/isp_\($0).dat" }
          )
          let missingISP = requiredISP.subtracting(collectedNames).sorted()
          if !missingISP.isEmpty {
            throw NativeSwiftOfflineFirmwareError.cameraFirmwareFailed(
              "MacBook Neo camera firmware is missing: " + missingISP.joined(separator: ", ")
            )
          }
        }
        try addToBuilder(&builder, files: ispFiles)
      } else if input.isNeo {
        let missingISP = SwiftISPFirmwareParser.neoRequiredSensors.map { "apple/isp_\($0).dat" }
          .sorted()
        throw NativeSwiftOfflineFirmwareError.cameraFirmwareFailed(
          "MacBook Neo camera firmware is missing: " + missingISP.joined(separator: ", ")
        )
      }

      // 6. Kernel / ASMedia
      if let kernelPath = input.kernelcachePath {
        let kernelFiles: [(String, SwiftFirmwareFile)]
        do {
          kernelFiles = try SwiftKernelFirmwareParser.collect(from: kernelPath, reader: fileReader)
        } catch {
          throw NativeSwiftOfflineFirmwareError.kernelFirmwareFailed(
            "Kernel firmware collection failed: \(error)"
          )
        }
        try addToBuilder(&builder, files: kernelFiles)
      }

      // 7. ALS (Neo exbright/LSCI vs non-Neo legacy als + HmCA*)
      var alsOutputFiles: [(String, SwiftFirmwareFile)] = []
      var neoRawLSCI: Data?
      if input.isNeo {
        guard let exbrightPlist = input.alsIORegPlist else {
          throw NativeSwiftOfflineFirmwareError.neoALSCalibrationFailed(
            "MacBook Neo ALS calibration collection failed: missing exbright IORegistry plist"
          )
        }
        do {
          let collected = try SwiftALSFirmwareParser.collectNeo(
            fromExbrightIORegPlist: exbrightPlist
          )
          alsOutputFiles = [(collected.file.name, collected.file)]
          neoRawLSCI = collected.rawLSCI
        } catch {
          throw NativeSwiftOfflineFirmwareError.neoALSCalibrationFailed(
            "MacBook Neo ALS calibration collection failed: \(error)"
          )
        }
      } else {
        do {
          alsOutputFiles = try SwiftALSFirmwareParser.collectLegacy(
            fromALSIORegPlist: input.alsIORegPlist,
            factoryDataDirectory: input.factoryDataDirectory,
            reader: fileReader
          )
        } catch {
          alsOutputFiles = []
        }
      }
      try addToBuilder(&builder, files: alsOutputFiles)

      // 8. Neo MT7932 radios + J7RP country policy (exact required vs optional rules)
      if input.isNeo {
        let radioRequired = input.requiredNeoPeripherals.contains(.radio)
        try collectNeoRadios(
          input: input,
          required: radioRequired,
          builder: &builder,
          warnings: &warnings
        )

        // 9. Neo Mesa Touch ID calibration (exact required vs optional rules, ZERO MSRk root keys)
        let touchIDRequired = input.requiredNeoPeripherals.contains(.touchID)
        try collectNeoTouchID(
          input: input,
          required: touchIDRequired,
          builder: &builder,
          warnings: &warnings
        )

        // 10. Neo firmware completeness verification (_validate_neo_firmware_package)
        try validateNeoFirmwareCompleteness(manifestLines: builder.manifestLines)
      }

      // 11. Assemble deterministic fallback archive entries (`asahi/all_firmware.tar.gz`)
      //     preserving directories, executable modes, and approved Wi-Fi alias metadata
      //     while keeping MSRk-* strictly excluded.
      try collectFallbackArchiveEntries(
        input: input,
        selectedWiFiSource: selectedWiFiSource,
        cameraDaemons: foundCameraDaemons,
        alsFiles: alsOutputFiles,
        neoRawLSCI: neoRawLSCI,
        into: &fallbackEntries
      )

      // 12. Transactionally emit 5-artifact output contract into 0700 outputDirectory
      let artifacts: SwiftFirmwareOutputArtifacts
      do {
        artifacts = try builder.writeOutputContract(
          to: outputDirectory,
          fallbackEntries: fallbackEntries
        )
      } catch {
        throw NativeSwiftOfflineFirmwareError.archiveEmissionFailed("\(error)")
      }

      return SwiftOfflineFirmwareParseResult(
        deviceClass: input.deviceClass,
        boardFamily: input.boardFamily,
        selectedWiFiSource: selectedWiFiSource,
        broadcomBoard: broadcomBoard,
        outputs: artifacts,
        warnings: warnings
      )
    }

    // MARK: - Validation & Helpers

    private func validateDescriptor(_ input: SwiftOfflineFirmwareInputDescriptor) throws {
      let bytes = Array(input.deviceClass.utf8)
      guard (2...32).contains(bytes.count),
        bytes[0] >= UInt8(ascii: "a") && bytes[0] <= UInt8(ascii: "z"),
        bytes.allSatisfy({
          ($0 >= UInt8(ascii: "a") && $0 <= UInt8(ascii: "z"))
            || ($0 >= UInt8(ascii: "0") && $0 <= UInt8(ascii: "9"))
        })
      else {
        throw NativeSwiftOfflineFirmwareError.invalidInputDescriptor(
          "invalid deviceClass: \(input.deviceClass)"
        )
      }

      // Unconditionally enforce MSRk-* exclusion and symlink-free invariant on every filesystem input.
      let requiredDirs: [URL] = [input.recoveryFirmwareDirectory]
      let optionalPaths: [URL?] = [
        input.installedSystemWiFiDirectory,
        input.fudFirmwareDirectory,
        input.recoveryCameraRoot,
        input.kernelcachePath,
        input.factoryDataDirectory,
        input.neoRadioRoot,
        input.neoISCContainerPath,
      ]
      for url in requiredDirs {
        do {
          try SwiftArchivePathValidator.rejectForbiddenRootKeyPath(url.path)
          try SwiftBoundedFileReader.ensureNoSymlinks(in: url)
        } catch {
          throw NativeSwiftOfflineFirmwareError.invalidInputDescriptor(
            "input path check failed for \(url.path): \(error)"
          )
        }
      }
      for case let url? in optionalPaths {
        do {
          try SwiftArchivePathValidator.rejectForbiddenRootKeyPath(url.path)
          try SwiftBoundedFileReader.ensureNoSymlinks(in: url)
        } catch {
          throw NativeSwiftOfflineFirmwareError.invalidInputDescriptor(
            "input path check failed for \(url.path): \(error)"
          )
        }
      }
    }

    private func uniqueFirmwareDataMap(
      _ entries: [(String, SwiftFirmwareFile)],
      duplicateError: (String) -> NativeSwiftOfflineFirmwareError
    ) throws -> [String: Data] {
      var map: [String: Data] = [:]
      map.reserveCapacity(entries.count)
      for (name, file) in entries {
        if map[name] != nil {
          throw duplicateError(name)
        }
        map[name] = file.data
      }
      return map
    }

    private func addToBuilder(
      _ builder: inout SwiftFirmwareArchiveBuilder,
      files: [(String, SwiftFirmwareFile)]
    ) throws {
      do {
        try builder.addFiles(files)
      } catch {
        throw NativeSwiftOfflineFirmwareError.archiveEmissionFailed("\(error)")
      }
    }

    private func collectNeoRadios(
      input: SwiftOfflineFirmwareInputDescriptor,
      required: Bool,
      builder: inout SwiftFirmwareArchiveBuilder,
      warnings: inout [SwiftOfflineFirmwareWarning]
    ) throws {
      do {
        guard let radioRoot = input.neoRadioRoot else {
          throw SwiftMT7932Error.missingInput("missing pre-acquired Neo 25G83 radio root")
        }
        guard let chosenPlist = input.neoChosenIORegPlist else {
          throw SwiftMT7932Error.invalidBluetoothAddress("missing pre-acquired /chosen plist")
        }

        let baseFiles = try SwiftMT7932FirmwareParser.collect(
          fromRoot: radioRoot,
          factoryDataDirectory: input.factoryDataDirectory,
          chosenPlistData: chosenPlist,
          includePolicy: false,
          policyPins: input.policyPinConfiguration,
          reader: fileReader
        )

        var policyFiles: [String: Data] = [:]
        var policyError: Error?
        do {
          let derived = try SwiftMT7932FirmwareParser.deriveCountryPolicy(
            fromRoot: radioRoot,
            pins: input.policyPinConfiguration,
            reader: fileReader
          )
          let missingBaseline = SwiftMT7932PolicyCompiler.requiredBaselinePolicies
            .map(\.path)
            .filter { derived[$0]?.isEmpty ?? true }
            .sorted()
          if !missingBaseline.isEmpty {
            throw SwiftMT7932Error.policyError(
              "missing required files: " + missingBaseline.joined(separator: ", ")
            )
          }
          policyFiles = derived
        } catch {
          policyError = error
        }

        var requiredNames = SwiftMT7932FirmwareParser.requiredBaseFirmwareNames
        if required {
          if let policyError {
            throw SwiftMT7932Error.policyError("Wi-Fi country policy: \(policyError)")
          }
          for item in SwiftMT7932PolicyCompiler.requiredBaselinePolicies {
            requiredNames.insert(item.path)
          }
        }

        var combined = baseFiles
        for (path, data) in policyFiles {
          combined[path] = data
        }
        let missing = requiredNames.filter { combined[$0]?.isEmpty ?? true }.sorted()
        if !missing.isEmpty {
          throw SwiftMT7932Error.missingInput(
            "missing required files: " + missing.joined(separator: ", ")
          )
        }

        if let policyError {
          warnings.append(
            SwiftOfflineFirmwareWarning(
              code: .neoWiFiPolicyOptionalUnavailable,
              message: "MacBook Neo Wi-Fi country policy unavailable: \(policyError)"
            )
          )
        }

        let sortedEntries = combined.keys.sorted().map { name in
          (name, SwiftFirmwareFile(name: name, data: combined[name]!))
        }
        try addToBuilder(&builder, files: sortedEntries)
      } catch let error as NativeSwiftOfflineFirmwareError {
        throw error
      } catch {
        if required {
          throw NativeSwiftOfflineFirmwareError.neoRadioFirmwareFailed(
            "MacBook Neo radio firmware collection failed: \(error)"
          )
        }
        warnings.append(
          SwiftOfflineFirmwareWarning(
            code: .neoRadioOptionalUnavailable,
            message: "MacBook Neo radio firmware unavailable: \(error)"
          )
        )
      }
    }

    private func collectNeoTouchID(
      input: SwiftOfflineFirmwareInputDescriptor,
      required: Bool,
      builder: inout SwiftFirmwareArchiveBuilder,
      warnings: inout [SwiftOfflineFirmwareWarning]
    ) throws {
      do {
        guard let armIOPlist = input.neoArmIOIORegPlist else {
          throw SwiftMesaError.invalidHardwareQuery("missing arm-io IORegistry plist")
        }
        let hasSensor = try SwiftMesaFirmwareParser.hasBuiltinSensor(
          fromArmIOIORegPlist: armIOPlist
        )
        if !hasSensor {
          return
        }
        guard let iscPath = input.neoISCContainerPath else {
          throw SwiftMesaError.containerError("missing pre-acquired ISC container image")
        }
        // Factory data is optional for complete combined FSCl records; SwiftMesaFirmwareParser
        // requires it only when resealing a standalone FSC2 IMG4.
        let files = try SwiftMesaFirmwareParser.collect(
          iscContainerFile: iscPath,
          factoryDirectory: input.factoryDataDirectory,
          reader: fileReader
        )
        guard
          files.contains(where: {
            $0.0 == SwiftMesaFirmwareParser.firmwareName && !$0.1.data.isEmpty
          })
        else {
          throw SwiftMesaError.invalidCalibration("sensor is present but calibration is missing")
        }
        try addToBuilder(&builder, files: files)
      } catch let error as NativeSwiftOfflineFirmwareError {
        throw error
      } catch {
        if required {
          throw NativeSwiftOfflineFirmwareError.neoTouchIDFailed(
            "MacBook Neo Touch ID collection failed: \(error)"
          )
        }
        warnings.append(
          SwiftOfflineFirmwareWarning(
            code: .neoTouchIDOptionalUnavailable,
            message: "MacBook Neo Touch ID calibration unavailable: \(error)"
          )
        )
      }
    }

    private func validateNeoFirmwareCompleteness(manifestLines: [String]) throws {
      var names = Set<String>()
      for line in manifestLines {
        let parts = line.split(separator: " ")
        if parts.count >= 2 {
          names.insert(String(parts[1]))
        }
      }
      var required: Set<String> = [
        "apple/tpmtfw-j700.bin",
        SwiftALSFirmwareParser.neoFirmwareName,
      ]
      for sensor in SwiftISPFirmwareParser.neoRequiredSensors {
        required.insert("apple/isp_\(sensor).dat")
      }
      let missing = required.subtracting(names).sorted()
      if !missing.isEmpty {
        throw NativeSwiftOfflineFirmwareError.neoFirmwareIncomplete(missing)
      }
    }

    private struct FallbackBudget {
      var entryCount = 0
      var totalBytes = 0

      mutating func recordEntry(bytes: Int = 0) throws {
        entryCount += 1
        guard entryCount <= NativeSwiftOfflineFirmwareParser.maxFallbackTraversalEntries else {
          throw NativeSwiftOfflineFirmwareError.archiveEmissionFailed(
            "fallback archive entry budget exceeded"
          )
        }
        guard bytes <= NativeSwiftOfflineFirmwareParser.maxFallbackTotalBytes - totalBytes else {
          throw NativeSwiftOfflineFirmwareError.archiveEmissionFailed(
            "fallback archive byte budget exceeded"
          )
        }
        totalBytes += bytes
      }
    }

    private func collectFallbackArchiveEntries(
      input: SwiftOfflineFirmwareInputDescriptor,
      selectedWiFiSource: WiFiFirmwareSource,
      cameraDaemons: [SwiftISPDaemonArtifact],
      alsFiles: [(String, SwiftFirmwareFile)],
      neoRawLSCI: Data?,
      into entries: inout [SwiftFallbackArchiveEntry]
    ) throws {
      var budget = FallbackBudget()
      var seenPaths = Set<String>()

      func appendUnique(_ entry: SwiftFallbackArchiveEntry) throws {
        if case .regularFile(let data, _) = entry.kind {
          try budget.recordEntry(bytes: data.count)
        } else {
          try budget.recordEntry()
        }
        guard seenPaths.insert(entry.path).inserted else {
          throw NativeSwiftOfflineFirmwareError.archiveEmissionFailed(
            "duplicate fallback archive path: \(entry.path)"
          )
        }
        entries.append(entry)
      }

      if let fudDir = input.fudFirmwareDirectory {
        try appendDirectoryTree(
          from: fudDir,
          archivePrefix: "fud_firmware",
          skipTopLevel: [],
          append: appendUnique
        )
      }

      let selectedAliases: [String: String]
      if selectedWiFiSource == .system, let systemWiFi = input.installedSystemWiFiDirectory {
        try appendDirectoryTree(
          from: input.recoveryFirmwareDirectory,
          archivePrefix: "firmware",
          skipTopLevel: ["wifi"],
          append: appendUnique
        )
        try appendDirectoryTree(
          from: systemWiFi,
          archivePrefix: "firmware/wifi",
          skipTopLevel: [],
          append: appendUnique
        )
        selectedAliases = input.installedSystemWiFiAliases
      } else {
        try appendDirectoryTree(
          from: input.recoveryFirmwareDirectory,
          archivePrefix: "firmware",
          skipTopLevel: [],
          append: appendUnique
        )
        selectedAliases = input.recoveryWiFiAliases
      }

      for aliasPath in selectedAliases.keys.sorted() {
        guard let target = selectedAliases[aliasPath] else { continue }
        let cleanAlias: String
        do {
          cleanAlias = try SwiftArchivePathValidator.validateMemberPath(aliasPath)
          try SwiftArchivePathValidator.rejectForbiddenRootKeyPath(cleanAlias)
          try SwiftArchivePathValidator.rejectForbiddenRootKeyPath(target)
          try SwiftArchivePathValidator.validateConfinedSymlink(
            memberPath: cleanAlias,
            target: target
          )
        } catch {
          throw NativeSwiftOfflineFirmwareError.archiveEmissionFailed(
            "invalid fallback Wi-Fi alias \(aliasPath) -> \(target): \(error)"
          )
        }
        let fullArchivePath = "firmware/wifi/\(cleanAlias)"
        try appendUnique(SwiftFallbackArchiveEntry(path: fullArchivePath, symlinkTarget: target))
      }

      for daemon in cameraDaemons {
        try appendUnique(
          SwiftFallbackArchiveEntry(path: daemon.name, data: daemon.data, mode: daemon.mode)
        )
      }

      try appendUnique(SwiftFallbackArchiveEntry(directoryPath: "apple", mode: 0o755))
      for (name, file) in alsFiles {
        try appendUnique(SwiftFallbackArchiveEntry(path: name, data: file.data, mode: 0o644))
      }

      // Preserve ONLY allowlisted raw ALS HmCA* factory files (NEVER MSRk-* root keys!).
      // Emit com.apple.factorydata/ directory entry whenever factoryDataDirectory is explicitly provided.
      if !input.isNeo, let factoryDir = input.factoryDataDirectory {
        try appendUnique(
          SwiftFallbackArchiveEntry(directoryPath: "com.apple.factorydata", mode: 0o755))
        let hmcaFiles = SwiftALSFirmwareParser.collectRawHmCA(from: factoryDir, reader: fileReader)
        for (_, hmca) in hmcaFiles {
          let fileName = (hmca.name as NSString).lastPathComponent
          try appendUnique(
            SwiftFallbackArchiveEntry(
              path: "com.apple.factorydata/\(fileName)",
              data: hmca.data,
              mode: 0o644
            )
          )
        }
      }

      if let neoRawLSCI {
        try appendUnique(
          SwiftFallbackArchiveEntry(path: "j700-exbright-LSCI.bin", data: neoRawLSCI, mode: 0o644)
        )
      }
    }

    private func appendDirectoryTree(
      from root: URL,
      archivePrefix: String,
      skipTopLevel: Set<String>,
      append: (SwiftFallbackArchiveEntry) throws -> Void
    ) throws {
      let rootFD: Int32
      do {
        rootFD = try SwiftBoundedFileReader.openConfinedDirectory(at: root)
      } catch {
        throw NativeSwiftOfflineFirmwareError.archiveEmissionFailed(
          "cannot open fallback source \(root.path): \(error)"
        )
      }
      defer { close(rootFD) }

      try append(SwiftFallbackArchiveEntry(directoryPath: archivePrefix, mode: 0o755))

      func walkFD(_ dirFD: Int32, dirLabel: String, relPrefix: String, depth: Int) throws {
        guard depth <= Self.maxFallbackTraversalDepth else {
          throw NativeSwiftOfflineFirmwareError.archiveEmissionFailed(
            "fallback archive directory nesting exceeds limit (\(Self.maxFallbackTraversalDepth))"
          )
        }
        let children: [String]
        do {
          children = try SwiftBoundedFileReader.listDirectoryEntries(dirFD: dirFD, label: dirLabel)
        } catch {
          throw NativeSwiftOfflineFirmwareError.archiveEmissionFailed(
            "cannot list fallback source \(dirLabel): \(error)"
          )
        }
        for name in children {
          if depth == 0 && skipTopLevel.contains(name) {
            continue
          }
          // Unconditionally exclude device-private Mesa root keys BEFORE stat/open/traversal.
          if SwiftArchivePathValidator.isForbiddenRootKeyBasename(name) {
            continue
          }
          let childLabel = "\(dirLabel)/\(name)"
          let archivePath = "\(relPrefix)/\(name)"
          var st = stat()
          guard fstatat(dirFD, name, &st, AT_SYMLINK_NOFOLLOW) == 0 else {
            throw NativeSwiftOfflineFirmwareError.archiveEmissionFailed(
              "cannot stat fallback entry \(childLabel)"
            )
          }
          let fmt = st.st_mode & S_IFMT
          if fmt == S_IFDIR {
            try append(SwiftFallbackArchiveEntry(directoryPath: archivePath, mode: 0o755))
            let subFD: Int32
            do {
              subFD = try SwiftBoundedFileReader.openConfinedSubdir(
                dirFD: dirFD,
                name: name,
                label: childLabel
              )
            } catch {
              throw NativeSwiftOfflineFirmwareError.archiveEmissionFailed(
                "cannot open fallback directory \(childLabel): \(error)"
              )
            }
            defer { close(subFD) }
            try walkFD(subFD, dirLabel: childLabel, relPrefix: archivePath, depth: depth + 1)
          } else if fmt == S_IFREG {
            let data: Data
            do {
              data = try SwiftBoundedFileReader.readRegularFileAt(
                dirFD: dirFD,
                name: name,
                logicalPath: childLabel,
                reader: fileReader
              )
            } catch {
              throw NativeSwiftOfflineFirmwareError.archiveEmissionFailed(
                "cannot read fallback file \(childLabel): \(error)"
              )
            }
            let normalizedMode: UInt32 = (st.st_mode & 0o111) != 0 ? 0o755 : 0o644
            try append(
              SwiftFallbackArchiveEntry(path: archivePath, data: data, mode: normalizedMode))
          } else if fmt == S_IFLNK {
            throw NativeSwiftOfflineFirmwareError.archiveEmissionFailed(
              "symlink forbidden in fallback source tree: \(childLabel)"
            )
          } else {
            throw NativeSwiftOfflineFirmwareError.archiveEmissionFailed(
              "non-regular file forbidden in fallback source tree: \(childLabel)"
            )
          }
        }
      }

      try walkFD(rootFD, dirLabel: root.path, relPrefix: archivePrefix, depth: 0)
    }
  }
#endif
