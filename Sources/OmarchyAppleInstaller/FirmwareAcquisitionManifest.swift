#if os(macOS)
  import CryptoKit
  import Darwin
  import Foundation

  /// Categories of bounded, allowlisted host inputs captured into a private
  /// `0700` firmware acquisition bundle.
  public enum FirmwareCaptureCategory: String, Codable, CaseIterable, Equatable, Hashable, Sendable
  {
    case iscFactory = "isc_factory"
    case ioregSnapshot = "ioreg_snapshot"
    case recoveryInput = "recovery_input"
    case ipswInput = "ipsw_input"
    case installedSystemWiFi = "installed_system_wifi"

    /// Canonical top-level directory prefix inside a bundle for this category.
    public var directoryPrefix: String {
      switch self {
      case .iscFactory:
        return "isc_factory"
      case .ioregSnapshot:
        return "ioreg_snapshots"
      case .recoveryInput:
        return "recovery_inputs"
      case .ipswInput:
        return "ipsw_inputs"
      case .installedSystemWiFi:
        return "installed_system_wifi"
      }
    }
  }

  /// Peripherals whose firmware collection outcome can be declared required or
  /// optional in a host's acquisition manifest.
  public enum FirmwarePeripheralRequirement:
    String, Codable, CaseIterable, Equatable, Hashable, Sendable
  {
    case wifi = "wifi"
    case bluetooth = "bluetooth"
    case camera = "camera"
    case multitouch = "multitouch"
    case kernel = "kernel"
    case als = "als"
    case asmedia = "asmedia"
    case radio = "radio"
    case touchID = "touch-id"
  }

  /// Exact path, byte-size, and SHA-256 pin for one Apple 25G83 Neo MT7932
  /// radio input (authoritative values from `j700-25G83-ranges.json` /
  /// `omarchy_apple_aea.py`).
  public struct PinnedRadio25G83Pin: Codable, Equatable, Hashable, Sendable {
    public let relativeSubpath: String
    public let sizeBytes: UInt64
    public let sha256: String

    public init(relativeSubpath: String, sizeBytes: UInt64, sha256: String) {
      self.relativeSubpath = relativeSubpath
      self.sizeBytes = sizeBytes
      self.sha256 = sha256
    }
  }

  /// Byte and file-count bounds enforced during acquisition and bundle validation.
  public struct FirmwareCaptureLimits: Codable, Equatable, Sendable {
    public let maxManifestBytes: UInt64
    public let maxFileCount: Int
    /// Upper bound on the privileged helper's in-memory read of `Apple_APFS_ISC`
    /// while carving out ONLY the bounded `FSCl`/`FSC2` calibration record
    /// (`omarchy_mesa.CONTAINER_MAXIMUM = 1 GiB`). The raw partition image NEVER
    /// crosses the acquisition seam onto disk.
    public let maxISCPartitionScanBytes: UInt64
    public let maxISCFactoryBytes: UInt64
    public let maxFactoryMetadataFileBytes: UInt64
    public let maxIORegSnapshotsBytes: UInt64
    public let maxRecoveryInputsBytes: UInt64
    public let maxIPSWInputsBytes: UInt64
    public let maxInstalledSystemWiFiBytes: UInt64
    public let maxWiFiAliasCount: Int
    public let maxTotalBundleBytes: UInt64

    /// Default production bounds across M1–M5 and Neo Macs.
    public static let `default` = FirmwareCaptureLimits(
      maxManifestBytes: 4 * 1_024 * 1_024,
      maxFileCount: 4_096,
      maxISCPartitionScanBytes: 1_073_741_824,
      maxISCFactoryBytes: 64 * 1_024 * 1_024,
      maxFactoryMetadataFileBytes: 16 * 1_024 * 1_024,
      maxIORegSnapshotsBytes: 32 * 1_024 * 1_024,
      maxRecoveryInputsBytes: 512 * 1_024 * 1_024,
      maxIPSWInputsBytes: 512 * 1_024 * 1_024,
      maxInstalledSystemWiFiBytes: 256 * 1_024 * 1_024,
      maxWiFiAliasCount: 8_192,
      maxTotalBundleBytes: 1_073_741_824
    )

    public init(
      maxManifestBytes: UInt64 = 4 * 1_024 * 1_024,
      maxFileCount: Int = 4_096,
      maxISCPartitionScanBytes: UInt64 = 1_073_741_824,
      maxISCFactoryBytes: UInt64 = 64 * 1_024 * 1_024,
      maxFactoryMetadataFileBytes: UInt64 = 16 * 1_024 * 1_024,
      maxIORegSnapshotsBytes: UInt64 = 32 * 1_024 * 1_024,
      maxRecoveryInputsBytes: UInt64 = 512 * 1_024 * 1_024,
      maxIPSWInputsBytes: UInt64 = 512 * 1_024 * 1_024,
      maxInstalledSystemWiFiBytes: UInt64 = 256 * 1_024 * 1_024,
      maxWiFiAliasCount: Int = 8_192,
      maxTotalBundleBytes: UInt64 = 1_073_741_824
    ) {
      self.maxManifestBytes = maxManifestBytes
      self.maxFileCount = maxFileCount
      self.maxISCPartitionScanBytes = maxISCPartitionScanBytes
      self.maxISCFactoryBytes = maxISCFactoryBytes
      self.maxFactoryMetadataFileBytes = maxFactoryMetadataFileBytes
      self.maxIORegSnapshotsBytes = maxIORegSnapshotsBytes
      self.maxRecoveryInputsBytes = maxRecoveryInputsBytes
      self.maxIPSWInputsBytes = maxIPSWInputsBytes
      self.maxInstalledSystemWiFiBytes = maxInstalledSystemWiFiBytes
      self.maxWiFiAliasCount = maxWiFiAliasCount
      self.maxTotalBundleBytes = maxTotalBundleBytes
    }

    public func categoryLimit(for category: FirmwareCaptureCategory) -> UInt64 {
      switch category {
      case .iscFactory:
        return maxISCFactoryBytes
      case .ioregSnapshot:
        return maxIORegSnapshotsBytes
      case .recoveryInput:
        return maxRecoveryInputsBytes
      case .ipswInput:
        return maxIPSWInputsBytes
      case .installedSystemWiFi:
        return maxInstalledSystemWiFiBytes
      }
    }
  }

  /// Verified regular `0600` file entry inside a firmware acquisition bundle.
  public struct FirmwareCapturedFile: Codable, Equatable, Hashable, Sendable {
    public let relativePath: String
    public let sizeBytes: UInt64
    public let sha256: String
    public let category: FirmwareCaptureCategory

    enum CodingKeys: String, CaseIterable, CodingKey {
      case relativePath = "relative_path"
      case sizeBytes = "size_bytes"
      case sha256 = "sha256"
      case category = "category"
    }

    public init(
      relativePath: String,
      sizeBytes: UInt64,
      sha256: String,
      category: FirmwareCaptureCategory
    ) {
      self.relativePath = relativePath
      self.sizeBytes = sizeBytes
      self.sha256 = sha256
      self.category = category
    }

    public init(from decoder: any Decoder) throws {
      try StrictJSONKeyValidator.rejectUnknownKeys(
        from: decoder,
        allowed: Set(CodingKeys.allCases.map(\.rawValue)),
        context: "captured_file"
      )
      let container = try decoder.container(keyedBy: CodingKeys.self)
      relativePath = try container.decode(String.self, forKey: .relativePath)
      sizeBytes = try container.decode(UInt64.self, forKey: .sizeBytes)
      sha256 = try container.decode(String.self, forKey: .sha256)
      category = try container.decode(FirmwareCaptureCategory.self, forKey: .category)
    }
  }

  /// Host metadata identifying the Mac and peripheral policy captured into the
  /// acquisition manifest.
  public struct FirmwareHostMetadata: Codable, Equatable, Sendable {
    public let deviceClass: String
    public let deviceIdentifier: String
    public let chipID: String
    public let macOSVersion: String
    public let sfrVersion: String
    public let requiredPeripherals: [FirmwarePeripheralRequirement]
    public let optionalPeripherals: [FirmwarePeripheralRequirement]

    enum CodingKeys: String, CaseIterable, CodingKey {
      case deviceClass = "device_class"
      case deviceIdentifier = "device_identifier"
      case chipID = "chip_id"
      case macOSVersion = "macos_version"
      case sfrVersion = "sfr_version"
      case requiredPeripherals = "required_peripherals"
      case optionalPeripherals = "optional_peripherals"
    }

    public init(
      deviceClass: String,
      deviceIdentifier: String,
      chipID: String,
      macOSVersion: String,
      sfrVersion: String,
      requiredPeripherals: [FirmwarePeripheralRequirement] = [],
      optionalPeripherals: [FirmwarePeripheralRequirement] = []
    ) {
      self.deviceClass = deviceClass
      self.deviceIdentifier = deviceIdentifier
      self.chipID = chipID
      self.macOSVersion = macOSVersion
      self.sfrVersion = sfrVersion
      self.requiredPeripherals = requiredPeripherals
      self.optionalPeripherals = optionalPeripherals
    }

    public init(from decoder: any Decoder) throws {
      try StrictJSONKeyValidator.rejectUnknownKeys(
        from: decoder,
        allowed: Set(CodingKeys.allCases.map(\.rawValue)),
        context: "host"
      )
      let container = try decoder.container(keyedBy: CodingKeys.self)
      deviceClass = try container.decode(String.self, forKey: .deviceClass)
      deviceIdentifier = try container.decode(String.self, forKey: .deviceIdentifier)
      chipID = try container.decode(String.self, forKey: .chipID)
      macOSVersion = try container.decode(String.self, forKey: .macOSVersion)
      sfrVersion = try container.decode(String.self, forKey: .sfrVersion)
      requiredPeripherals = try container.decode(
        [FirmwarePeripheralRequirement].self,
        forKey: .requiredPeripherals
      )
      optionalPeripherals = try container.decode(
        [FirmwarePeripheralRequirement].self,
        forKey: .optionalPeripherals
      )
    }
  }

  /// Allowlisted `Apple_APFS_ISC` carved calibration and Mesa/ALS factory-cache
  /// captures.
  ///
  /// Explicitly excludes raw whole-partition `Apple_APFS_ISC` dumps (which could
  /// contain the Hardware volume's `MSRk-*` private keys) and device-private root
  /// keys (`MSRk-*`, `apple/msrk-j700.bin`; see `omarchy_asahi.py`
  /// `COLLECT_NEO_ROOT_KEY = False` and `architecture_review_plan.md` §3.1.7).
  /// Only the single carved `FSCl`/`FSC2` calibration record
  /// (`isc_factory/mesa_calibration.der`), `seal-*` (excluding `*-current`),
  /// SHA-256-matched `trustobject-<sha256>` (plus optional matching
  /// `trustobject-current`), and non-Neo `HmCA*` ALS records are admitted.
  public struct ISCFactoryCaptureSection: Codable, Equatable, Sendable {
    public let mesaCalibrationRecord: FirmwareCapturedFile?
    public let sealRecord: FirmwareCapturedFile?
    public let trustObject: FirmwareCapturedFile?
    public let trustObjectCurrent: FirmwareCapturedFile?
    public let hmcaRecords: [FirmwareCapturedFile]
    public let bwclRecord: FirmwareCapturedFile?
    public let adclRecord: FirmwareCapturedFile?
    public let dcfgRecord: FirmwareCapturedFile?
    public let gpcdRecord: FirmwareCapturedFile?

    enum CodingKeys: String, CaseIterable, CodingKey {
      case mesaCalibrationRecord = "mesa_calibration_record"
      case sealRecord = "seal_record"
      case trustObject = "trust_object"
      case trustObjectCurrent = "trust_object_current"
      case hmcaRecords = "hmca_records"
      case bwclRecord = "bwcl_record"
      case adclRecord = "adcl_record"
      case dcfgRecord = "dcfg_record"
      case gpcdRecord = "gpcd_record"
    }

    public init(
      mesaCalibrationRecord: FirmwareCapturedFile? = nil,
      sealRecord: FirmwareCapturedFile? = nil,
      trustObject: FirmwareCapturedFile? = nil,
      trustObjectCurrent: FirmwareCapturedFile? = nil,
      hmcaRecords: [FirmwareCapturedFile] = [],
      bwclRecord: FirmwareCapturedFile? = nil,
      adclRecord: FirmwareCapturedFile? = nil,
      dcfgRecord: FirmwareCapturedFile? = nil,
      gpcdRecord: FirmwareCapturedFile? = nil
    ) {
      self.mesaCalibrationRecord = mesaCalibrationRecord
      self.sealRecord = sealRecord
      self.trustObject = trustObject
      self.trustObjectCurrent = trustObjectCurrent
      self.hmcaRecords = hmcaRecords
      self.bwclRecord = bwclRecord
      self.adclRecord = adclRecord
      self.dcfgRecord = dcfgRecord
      self.gpcdRecord = gpcdRecord
    }

    public init(from decoder: any Decoder) throws {
      try StrictJSONKeyValidator.rejectUnknownKeys(
        from: decoder,
        allowed: Set(CodingKeys.allCases.map(\.rawValue)),
        context: "isc_factory"
      )
      let container = try decoder.container(keyedBy: CodingKeys.self)
      mesaCalibrationRecord = try StrictJSONKeyValidator.decodeOptionalNoNull(
        FirmwareCapturedFile.self,
        from: container,
        forKey: .mesaCalibrationRecord,
        context: "isc_factory"
      )
      sealRecord = try StrictJSONKeyValidator.decodeOptionalNoNull(
        FirmwareCapturedFile.self,
        from: container,
        forKey: .sealRecord,
        context: "isc_factory"
      )
      trustObject = try StrictJSONKeyValidator.decodeOptionalNoNull(
        FirmwareCapturedFile.self,
        from: container,
        forKey: .trustObject,
        context: "isc_factory"
      )
      trustObjectCurrent = try StrictJSONKeyValidator.decodeOptionalNoNull(
        FirmwareCapturedFile.self,
        from: container,
        forKey: .trustObjectCurrent,
        context: "isc_factory"
      )
      hmcaRecords = try container.decode([FirmwareCapturedFile].self, forKey: .hmcaRecords)
      bwclRecord = try StrictJSONKeyValidator.decodeOptionalNoNull(
        FirmwareCapturedFile.self,
        from: container,
        forKey: .bwclRecord,
        context: "isc_factory"
      )
      adclRecord = try StrictJSONKeyValidator.decodeOptionalNoNull(
        FirmwareCapturedFile.self,
        from: container,
        forKey: .adclRecord,
        context: "isc_factory"
      )
      dcfgRecord = try StrictJSONKeyValidator.decodeOptionalNoNull(
        FirmwareCapturedFile.self,
        from: container,
        forKey: .dcfgRecord,
        context: "isc_factory"
      )
      gpcdRecord = try StrictJSONKeyValidator.decodeOptionalNoNull(
        FirmwareCapturedFile.self,
        from: container,
        forKey: .gpcdRecord,
        context: "isc_factory"
      )
    }

    public func encode(to encoder: any Encoder) throws {
      var container = encoder.container(keyedBy: CodingKeys.self)
      try container.encodeIfPresent(mesaCalibrationRecord, forKey: .mesaCalibrationRecord)
      try container.encodeIfPresent(sealRecord, forKey: .sealRecord)
      try container.encodeIfPresent(trustObject, forKey: .trustObject)
      try container.encodeIfPresent(trustObjectCurrent, forKey: .trustObjectCurrent)
      try container.encode(hmcaRecords, forKey: .hmcaRecords)
      try container.encodeIfPresent(bwclRecord, forKey: .bwclRecord)
      try container.encodeIfPresent(adclRecord, forKey: .adclRecord)
      try container.encodeIfPresent(dcfgRecord, forKey: .dcfgRecord)
      try container.encodeIfPresent(gpcdRecord, forKey: .gpcdRecord)
    }

    public var allFiles: [FirmwareCapturedFile] {
      var list: [FirmwareCapturedFile] = []
      if let mesaCalibrationRecord { list.append(mesaCalibrationRecord) }
      if let sealRecord { list.append(sealRecord) }
      if let trustObject { list.append(trustObject) }
      if let trustObjectCurrent { list.append(trustObjectCurrent) }
      list.append(contentsOf: hmcaRecords)
      if let bwclRecord { list.append(bwclRecord) }
      if let adclRecord { list.append(adclRecord) }
      if let dcfgRecord { list.append(dcfgRecord) }
      if let gpcdRecord { list.append(gpcdRecord) }
      return list
    }
  }

  /// Captured IORegistry snapshots (`chosen`, `exbright`/`LSCI`, `als`, `wlan`,
  /// `arm-io`/`spi2`) and machine-specific `BWC2-*` factory calibration record.
  public struct IORegSnapshotsCaptureSection: Codable, Equatable, Sendable {
    public let chosenPlist: FirmwareCapturedFile?
    public let exbrightLSCIPlist: FirmwareCapturedFile?
    public let alsPlist: FirmwareCapturedFile?
    public let wlanPlist: FirmwareCapturedFile?
    public let armIOSPI2Plist: FirmwareCapturedFile?
    public let bwc2Record: FirmwareCapturedFile?

    enum CodingKeys: String, CaseIterable, CodingKey {
      case chosenPlist = "chosen_plist"
      case exbrightLSCIPlist = "exbright_lsci_plist"
      case alsPlist = "als_plist"
      case wlanPlist = "wlan_plist"
      case armIOSPI2Plist = "arm_io_spi2_plist"
      case bwc2Record = "bwc2_record"
    }

    public init(
      chosenPlist: FirmwareCapturedFile? = nil,
      exbrightLSCIPlist: FirmwareCapturedFile? = nil,
      alsPlist: FirmwareCapturedFile? = nil,
      wlanPlist: FirmwareCapturedFile? = nil,
      armIOSPI2Plist: FirmwareCapturedFile? = nil,
      bwc2Record: FirmwareCapturedFile? = nil
    ) {
      self.chosenPlist = chosenPlist
      self.exbrightLSCIPlist = exbrightLSCIPlist
      self.alsPlist = alsPlist
      self.wlanPlist = wlanPlist
      self.armIOSPI2Plist = armIOSPI2Plist
      self.bwc2Record = bwc2Record
    }

    public init(from decoder: any Decoder) throws {
      try StrictJSONKeyValidator.rejectUnknownKeys(
        from: decoder,
        allowed: Set(CodingKeys.allCases.map(\.rawValue)),
        context: "ioreg_snapshots"
      )
      let container = try decoder.container(keyedBy: CodingKeys.self)
      chosenPlist = try StrictJSONKeyValidator.decodeOptionalNoNull(
        FirmwareCapturedFile.self,
        from: container,
        forKey: .chosenPlist,
        context: "ioreg_snapshots"
      )
      exbrightLSCIPlist = try StrictJSONKeyValidator.decodeOptionalNoNull(
        FirmwareCapturedFile.self,
        from: container,
        forKey: .exbrightLSCIPlist,
        context: "ioreg_snapshots"
      )
      alsPlist = try StrictJSONKeyValidator.decodeOptionalNoNull(
        FirmwareCapturedFile.self,
        from: container,
        forKey: .alsPlist,
        context: "ioreg_snapshots"
      )
      wlanPlist = try StrictJSONKeyValidator.decodeOptionalNoNull(
        FirmwareCapturedFile.self,
        from: container,
        forKey: .wlanPlist,
        context: "ioreg_snapshots"
      )
      armIOSPI2Plist = try StrictJSONKeyValidator.decodeOptionalNoNull(
        FirmwareCapturedFile.self,
        from: container,
        forKey: .armIOSPI2Plist,
        context: "ioreg_snapshots"
      )
      bwc2Record = try StrictJSONKeyValidator.decodeOptionalNoNull(
        FirmwareCapturedFile.self,
        from: container,
        forKey: .bwc2Record,
        context: "ioreg_snapshots"
      )
    }

    public var allFiles: [FirmwareCapturedFile] {
      [chosenPlist, exbrightLSCIPlist, alsPlist, wlanPlist, armIOSPI2Plist, bwc2Record].compactMap {
        $0
      }
    }
  }

  /// Captured Recovery ramdisk inputs (Wi-Fi, Bluetooth, camera daemons in
  /// `usr/sbin` and `usr/libexec` for both `appleh13camerad` and
  /// `appleh16camerad`, multitouch, kernel, ALS, and ASMedia).
  public struct RecoveryInputsCaptureSection: Codable, Equatable, Sendable {
    public let wifiFiles: [FirmwareCapturedFile]
    public let wifiAliases: [String: String]
    public let bluetoothFiles: [FirmwareCapturedFile]
    public let cameraDaemons: [FirmwareCapturedFile]
    public let multitouchFiles: [FirmwareCapturedFile]
    public let kernelFiles: [FirmwareCapturedFile]
    public let alsFiles: [FirmwareCapturedFile]
    public let asmediaFiles: [FirmwareCapturedFile]

    enum CodingKeys: String, CaseIterable, CodingKey {
      case wifiFiles = "wifi_files"
      case wifiAliases = "wifi_aliases"
      case bluetoothFiles = "bluetooth_files"
      case cameraDaemons = "camera_daemons"
      case multitouchFiles = "multitouch_files"
      case kernelFiles = "kernel_files"
      case alsFiles = "als_files"
      case asmediaFiles = "asmedia_files"
    }

    public init(
      wifiFiles: [FirmwareCapturedFile] = [],
      wifiAliases: [String: String] = [:],
      bluetoothFiles: [FirmwareCapturedFile] = [],
      cameraDaemons: [FirmwareCapturedFile] = [],
      multitouchFiles: [FirmwareCapturedFile] = [],
      kernelFiles: [FirmwareCapturedFile] = [],
      alsFiles: [FirmwareCapturedFile] = [],
      asmediaFiles: [FirmwareCapturedFile] = []
    ) {
      self.wifiFiles = wifiFiles
      self.wifiAliases = wifiAliases
      self.bluetoothFiles = bluetoothFiles
      self.cameraDaemons = cameraDaemons
      self.multitouchFiles = multitouchFiles
      self.kernelFiles = kernelFiles
      self.alsFiles = alsFiles
      self.asmediaFiles = asmediaFiles
    }

    public init(from decoder: any Decoder) throws {
      try StrictJSONKeyValidator.rejectUnknownKeys(
        from: decoder,
        allowed: Set(CodingKeys.allCases.map(\.rawValue)),
        context: "recovery_inputs"
      )
      let container = try decoder.container(keyedBy: CodingKeys.self)
      wifiFiles = try container.decode([FirmwareCapturedFile].self, forKey: .wifiFiles)
      wifiAliases =
        try StrictJSONKeyValidator.decodeOptionalNoNull(
          [String: String].self,
          from: container,
          forKey: .wifiAliases,
          context: "recovery_inputs"
        ) ?? [:]
      bluetoothFiles = try container.decode([FirmwareCapturedFile].self, forKey: .bluetoothFiles)
      cameraDaemons = try container.decode([FirmwareCapturedFile].self, forKey: .cameraDaemons)
      multitouchFiles = try container.decode([FirmwareCapturedFile].self, forKey: .multitouchFiles)
      kernelFiles = try container.decode([FirmwareCapturedFile].self, forKey: .kernelFiles)
      alsFiles = try container.decode([FirmwareCapturedFile].self, forKey: .alsFiles)
      asmediaFiles = try container.decode([FirmwareCapturedFile].self, forKey: .asmediaFiles)
    }

    public func encode(to encoder: any Encoder) throws {
      var container = encoder.container(keyedBy: CodingKeys.self)
      try container.encode(wifiFiles, forKey: .wifiFiles)
      if !wifiAliases.isEmpty {
        try container.encode(wifiAliases, forKey: .wifiAliases)
      }
      try container.encode(bluetoothFiles, forKey: .bluetoothFiles)
      try container.encode(cameraDaemons, forKey: .cameraDaemons)
      try container.encode(multitouchFiles, forKey: .multitouchFiles)
      try container.encode(kernelFiles, forKey: .kernelFiles)
      try container.encode(alsFiles, forKey: .alsFiles)
      try container.encode(asmediaFiles, forKey: .asmediaFiles)
    }

    public var allFiles: [FirmwareCapturedFile] {
      wifiFiles + bluetoothFiles + cameraDaemons + multitouchFiles + kernelFiles + alsFiles
        + asmediaFiles
    }
  }

  /// Captured IPSW FUD/IM4P/kernelcache inputs and pinned Apple 25G83 Neo
  /// MT7932 radio inputs.
  ///
  /// Audit note on upstream `.28/stub.py:475-482` factory-cache archiving:
  /// Upstream `stub.py` passed `-C os.path.dirname(FACTORY_DIR) com.apple.factorydata`
  /// directly to `tar czf all_firmware.tar.gz`, which would archive the entire
  /// live factory-cache directory — including device-private `MSRk-*` root keys
  /// alongside `HmCA*` ALS files. This contract explicitly breaks with that
  /// behavior: neither `ipswInputs` nor `iscFactory` ever captures or archives
  /// the raw `com.apple.factorydata` directory, whole raw `Apple_APFS_ISC`
  /// partitions, or any device-private root key. Only explicitly allowlisted
  /// `HmCA*` (for non-Neo ALS), carved `FSCl`/`FSC2` calibration records,
  /// `seal-*` + validated `trustobject-*` (for Mesa FSC2 resealing), and
  /// `BWC2-*` (for MT7932) enter the bundle as regular `0600` files, and FUD
  /// `.im4p` entries are materialized as regular `0600` files (eliminating
  /// `.28/stub.py:443` symlinks and `omarchy_apple_aea.py:687` live
  /// factory-data symlinks).
  public struct IPSWInputsCaptureSection: Codable, Equatable, Sendable {
    public let fudFirmwareFiles: [FirmwareCapturedFile]
    public let kernelcache: FirmwareCapturedFile?
    public let pinnedRadio25G83Files: [FirmwareCapturedFile]
    public let audioTuningFiles: [FirmwareCapturedFile]
    public let displayCalibrationFiles: [FirmwareCapturedFile]
    public let displayVendorCalibration: FirmwareCapturedFile?
    public let ispANEFile: FirmwareCapturedFile?
    public let centauriFiles: [FirmwareCapturedFile]
    public let touchscreenFirmware: FirmwareCapturedFile?

    enum CodingKeys: String, CaseIterable, CodingKey {
      case fudFirmwareFiles = "fud_firmware_files"
      case kernelcache = "kernelcache"
      case pinnedRadio25G83Files = "pinned_radio_25g83_files"
      case audioTuningFiles = "audio_tuning_files"
      case displayCalibrationFiles = "display_calibration_files"
      case displayVendorCalibration = "display_vendor_calibration"
      case ispANEFile = "isp_ane_file"
      case centauriFiles = "centauri_files"
      case touchscreenFirmware = "touchscreen_firmware"
    }

    public init(
      fudFirmwareFiles: [FirmwareCapturedFile] = [],
      kernelcache: FirmwareCapturedFile? = nil,
      pinnedRadio25G83Files: [FirmwareCapturedFile] = [],
      audioTuningFiles: [FirmwareCapturedFile] = [],
      displayCalibrationFiles: [FirmwareCapturedFile] = [],
      displayVendorCalibration: FirmwareCapturedFile? = nil,
      ispANEFile: FirmwareCapturedFile? = nil,
      centauriFiles: [FirmwareCapturedFile] = [],
      touchscreenFirmware: FirmwareCapturedFile? = nil
    ) {
      self.fudFirmwareFiles = fudFirmwareFiles
      self.kernelcache = kernelcache
      self.pinnedRadio25G83Files = pinnedRadio25G83Files
      self.audioTuningFiles = audioTuningFiles
      self.displayCalibrationFiles = displayCalibrationFiles
      self.displayVendorCalibration = displayVendorCalibration
      self.ispANEFile = ispANEFile
      self.centauriFiles = centauriFiles
      self.touchscreenFirmware = touchscreenFirmware
    }

    public init(from decoder: any Decoder) throws {
      try StrictJSONKeyValidator.rejectUnknownKeys(
        from: decoder,
        allowed: Set(CodingKeys.allCases.map(\.rawValue)),
        context: "ipsw_inputs"
      )
      let container = try decoder.container(keyedBy: CodingKeys.self)
      fudFirmwareFiles = try container.decode(
        [FirmwareCapturedFile].self,
        forKey: .fudFirmwareFiles
      )
      kernelcache = try StrictJSONKeyValidator.decodeOptionalNoNull(
        FirmwareCapturedFile.self,
        from: container,
        forKey: .kernelcache,
        context: "ipsw_inputs"
      )
      pinnedRadio25G83Files = try container.decode(
        [FirmwareCapturedFile].self,
        forKey: .pinnedRadio25G83Files
      )
      audioTuningFiles =
        try StrictJSONKeyValidator.decodeOptionalNoNull(
          [FirmwareCapturedFile].self,
          from: container,
          forKey: .audioTuningFiles,
          context: "ipsw_inputs"
        ) ?? []
      displayCalibrationFiles =
        try StrictJSONKeyValidator.decodeOptionalNoNull(
          [FirmwareCapturedFile].self,
          from: container,
          forKey: .displayCalibrationFiles,
          context: "ipsw_inputs"
        ) ?? []
      displayVendorCalibration = try StrictJSONKeyValidator.decodeOptionalNoNull(
        FirmwareCapturedFile.self,
        from: container,
        forKey: .displayVendorCalibration,
        context: "ipsw_inputs"
      )
      ispANEFile = try StrictJSONKeyValidator.decodeOptionalNoNull(
        FirmwareCapturedFile.self,
        from: container,
        forKey: .ispANEFile,
        context: "ipsw_inputs"
      )
      centauriFiles =
        try StrictJSONKeyValidator.decodeOptionalNoNull(
          [FirmwareCapturedFile].self,
          from: container,
          forKey: .centauriFiles,
          context: "ipsw_inputs"
        ) ?? []
      touchscreenFirmware = try StrictJSONKeyValidator.decodeOptionalNoNull(
        FirmwareCapturedFile.self,
        from: container,
        forKey: .touchscreenFirmware,
        context: "ipsw_inputs"
      )
    }

    public func encode(to encoder: any Encoder) throws {
      var container = encoder.container(keyedBy: CodingKeys.self)
      try container.encode(fudFirmwareFiles, forKey: .fudFirmwareFiles)
      try container.encodeIfPresent(kernelcache, forKey: .kernelcache)
      try container.encode(pinnedRadio25G83Files, forKey: .pinnedRadio25G83Files)
      if !audioTuningFiles.isEmpty {
        try container.encode(audioTuningFiles, forKey: .audioTuningFiles)
      }
      if !displayCalibrationFiles.isEmpty {
        try container.encode(displayCalibrationFiles, forKey: .displayCalibrationFiles)
      }
      try container.encodeIfPresent(displayVendorCalibration, forKey: .displayVendorCalibration)
      try container.encodeIfPresent(ispANEFile, forKey: .ispANEFile)
      if !centauriFiles.isEmpty {
        try container.encode(centauriFiles, forKey: .centauriFiles)
      }
      try container.encodeIfPresent(touchscreenFirmware, forKey: .touchscreenFirmware)
    }

    public var allFiles: [FirmwareCapturedFile] {
      var list = fudFirmwareFiles
      if let kernelcache { list.append(kernelcache) }
      list.append(contentsOf: pinnedRadio25G83Files)
      list.append(contentsOf: audioTuningFiles)
      list.append(contentsOf: displayCalibrationFiles)
      if let displayVendorCalibration { list.append(displayVendorCalibration) }
      if let ispANEFile { list.append(ispANEFile) }
      list.append(contentsOf: centauriFiles)
      if let touchscreenFirmware { list.append(touchscreenFirmware) }
      return list
    }
  }

  /// Bounded installed-system Wi-Fi fallback tree captured from the sealed,
  /// read-only macOS system volume (`/usr/share/firmware/wifi`), replacing live
  /// symlink traversal in `omarchy_wifi.py`.
  public struct InstalledSystemWiFiCaptureSection: Codable, Equatable, Sendable {
    public let sourceVolumeReadOnly: Bool
    public let files: [FirmwareCapturedFile]
    public let wifiAliases: [String: String]

    enum CodingKeys: String, CaseIterable, CodingKey {
      case sourceVolumeReadOnly = "source_volume_read_only"
      case files = "files"
      case wifiAliases = "wifi_aliases"
    }

    public init(
      sourceVolumeReadOnly: Bool = false,
      files: [FirmwareCapturedFile] = [],
      wifiAliases: [String: String] = [:]
    ) {
      self.sourceVolumeReadOnly = sourceVolumeReadOnly
      self.files = files
      self.wifiAliases = wifiAliases
    }

    public init(from decoder: any Decoder) throws {
      try StrictJSONKeyValidator.rejectUnknownKeys(
        from: decoder,
        allowed: Set(CodingKeys.allCases.map(\.rawValue)),
        context: "installed_system_wifi"
      )
      let container = try decoder.container(keyedBy: CodingKeys.self)
      sourceVolumeReadOnly = try container.decode(Bool.self, forKey: .sourceVolumeReadOnly)
      files = try container.decode([FirmwareCapturedFile].self, forKey: .files)
      wifiAliases =
        try StrictJSONKeyValidator.decodeOptionalNoNull(
          [String: String].self,
          from: container,
          forKey: .wifiAliases,
          context: "installed_system_wifi"
        ) ?? [:]
    }

    public func encode(to encoder: any Encoder) throws {
      var container = encoder.container(keyedBy: CodingKeys.self)
      try container.encode(sourceVolumeReadOnly, forKey: .sourceVolumeReadOnly)
      try container.encode(files, forKey: .files)
      if !wifiAliases.isEmpty {
        try container.encode(wifiAliases, forKey: .wifiAliases)
      }
    }
  }

  /// Errors thrown when validating a firmware acquisition manifest or on-disk
  /// bundle.
  public enum FirmwareAcquisitionManifestError: Error, Equatable, Sendable {
    case invalidBundlePath(String)
    case symlinkEncountered(String)
    case unsafeDirectoryPermissions(path: String, mode: UInt16)
    case unexpectedOwner(path: String, expected: uid_t, actual: uid_t)
    case crossDeviceBoundary(String)
    case missingManifest
    case manifestTooLarge(UInt64)
    case invalidManifestJSON(String)
    case duplicateJSONKey(String)
    case unsupportedSchemaVersion(Int)
    case invalidHostMetadata(String)
    case invalidCapturedFilePath(String)
    case forbiddenKeyFile(String)
    case disallowedFileInSection(section: String, path: String)
    case invalidMesaCalibrationRecord(String)
    case unpinned25G83RadioFile(path: String, detail: String)
    case categoryMismatch(
      path: String,
      expected: FirmwareCaptureCategory,
      actual: FirmwareCaptureCategory
    )
    case duplicateCapturedPath(String)
    case invalidSHA256Format(String)
    case emptyCapturedFile(String)
    case trustObjectMismatch(String)
    case nonReadOnlySystemWiFiSource
    case wifiAliasCountExceeded(section: String, count: Int, limit: Int)
    case invalidWiFiAlias(section: String, alias: String, target: String, detail: String)
    case fileCountExceeded(count: Int, limit: Int)
    case categoryByteLimitExceeded(category: FirmwareCaptureCategory, bytes: UInt64, limit: UInt64)
    case totalByteLimitExceeded(bytes: UInt64, limit: UInt64)
    case nonRegularFile(String)
    case hardlinkedFile(path: String, linkCount: UInt64)
    case unsafeFilePermissions(path: String, mode: UInt16)
    case duplicateInode(String)
    case missingBundleFile(String)
    case unlistedBundleEntry(String)
    case emptyUnlistedDirectory(String)
    case sizeMismatch(path: String, expected: UInt64, actual: UInt64)
    case digestMismatch(path: String, expected: String, actual: String)
    case ioError(path: String, errno: Int32)
  }

  /// A validated, symlink-free, SHA-256-verified firmware acquisition bundle on
  /// disk ready to cross the `OfflineFirmwareParsing` seam.
  public struct AcquiredFirmwareBundle: Equatable, Sendable {
    public let bundleDirectoryURL: URL
    public let manifest: FirmwareAcquisitionManifest
    public let manifestSHA256: String
    public let totalBytes: UInt64

    public init(
      bundleDirectoryURL: URL,
      manifest: FirmwareAcquisitionManifest,
      manifestSHA256: String,
      totalBytes: UInt64
    ) {
      self.bundleDirectoryURL = bundleDirectoryURL
      self.manifest = manifest
      self.manifestSHA256 = manifestSHA256
      self.totalBytes = totalBytes
    }
  }

  /// Versioned (`schemaVersion = 1`) allowlisted, symlink-free contract
  /// separating privileged host acquisition from offline firmware parsing.
  public struct FirmwareAcquisitionManifest: Codable, Equatable, Sendable {
    public static let currentSchemaVersion = 1
    public static let manifestFileName = "acquisition-manifest.json"
    /// Per-file cap for Recovery/IPSW/System peripheral firmware files (Wi-Fi,
    /// Bluetooth, ISP camera daemons, Multitouch/FUD), aligned 1:1 with Adapter B
    /// (`SwiftBoundedFileReader.defaultMaxFileBytes = 64 MiB`) and Adapter A
    /// (`omarchy_offline_firmware_worker.MAX_PERIPHERAL_FILE_BYTES`).
    public static let maxPeripheralFileBytes: UInt64 = 64 * 1_024 * 1_024
    public static let maxBluetoothFileBytes: UInt64 = maxPeripheralFileBytes
    /// Per-file cap for Recovery/IPSW kernelcache inputs, aligned 1:1 with
    /// `SwiftKernelFirmwareParser` (`256 MiB`) and Adapter A.
    public static let maxKernelFileBytes: UInt64 = 256 * 1_024 * 1_024
    /// Per-file cap for Recovery ASMedia firmware inputs, aligned 1:1 with
    /// `FirmwareOutputContractVerifier.defaultMaxASMediaBytes` and
    /// `BootAndRecoveryStager` (`16 MiB`).
    public static let maxASMediaFileBytes: UInt64 = 16 * 1_024 * 1_024

    /// Authoritative Apple 25G83 Neo MT7932 radio file pins derived from
    /// `Engine/RestoreImage/Tests/RestoreImageCoreTests/Fixtures/j700-25G83-ranges.json`
    /// and `Engine/overlay/src/omarchy_apple_aea.py`.
    public static let authoritative25G83RadioPins: [String: PinnedRadio25G83Pin] = {
      let entries: [PinnedRadio25G83Pin] = [
        PinnedRadio25G83Pin(
          relativeSubpath: "sunrise/IZUBA_W7932_2.bin",
          sizeBytes: 1_190_788,
          sha256: "aa9ca3443279aa2878ca8275e69829d429fa8856ca74b84da1f65f7c2da989d4"
        ),
        PinnedRadio25G83Pin(
          relativeSubpath: "sunrise/IZUBA_WIFI_MT7932_patch_mcu_1_2_hdr.bin",
          sizeBytes: 33_568,
          sha256: "60e37f53dbc6d757c2a23fb125e53b0b04c0104be5315910885955d0f6b57379"
        ),
        PinnedRadio25G83Pin(
          relativeSubpath: "sunrise/IZUBA_PPR_MT7932.bin",
          sizeBytes: 412,
          sha256: "5b3193034aed2b73be88dc8074699992a04c0e450d051d52af44489093b9b1e8"
        ),
        PinnedRadio25G83Pin(
          relativeSubpath: "sunrise/IZUBA_wifi.cfg",
          sizeBytes: 1_696,
          sha256: "9f1adcb329c47a25421cad3ede473e1fdf41edb36f295f17f021d2689430899d"
        ),
        PinnedRadio25G83Pin(
          relativeSubpath: "sunrise/IZUBA_db.dat",
          sizeBytes: 133_959,
          sha256: "a61e0b70cbc9a381fc41ff9afa8f036cbd032cadad66209134d4a5adfa18c8b2"
        ),
        PinnedRadio25G83Pin(
          relativeSubpath: "sunrise/IZUBA_TxPwrLimit_MT79x1.dat",
          sizeBytes: 20_104_839,
          sha256: "03ee51df5231d131c1976f1d2ea7f81a1396988e63a132a318a9893e8ef5ec38"
        ),
        PinnedRadio25G83Pin(
          relativeSubpath: "sunrise/IZUBA_TxPwrLimit_SAR.dat",
          sizeBytes: 153_930,
          sha256: "d8dc9dfff2ad2d1ddf301d892e60c93f476603992f71de9e742194a395ca850d"
        ),
        PinnedRadio25G83Pin(
          relativeSubpath: "sunrise/IZUBA_TxPwrLimit_2gCommonPath.dat",
          sizeBytes: 48_957,
          sha256: "43185e334cb074b9c89b71aa6440d5d22cc45e9d8dc1fdc66c8a4933f2376b6c"
        ),
        PinnedRadio25G83Pin(
          relativeSubpath: "sunrise/IZUBA_TxPwrLimit_SDB.dat",
          sizeBytes: 1_119,
          sha256: "042906f4b23f05d82f211549b22f195a57d3437b137009fda0a0e40935abbfd0"
        ),
        PinnedRadio25G83Pin(
          relativeSubpath: "bluetooth/MT7932B0_OS_TypeB_0.1.44.0_241001003711.bin",
          sizeBytes: 603_360,
          sha256: "01cce2cbcdaf712d0f44472260e4cf1cf129f3abf4be60c035b26a8cf2f7f76e"
        ),
        PinnedRadio25G83Pin(
          relativeSubpath: "bluetooth/MT7932B1_OS_TypeB_0.1.133.0_260128190103.bin",
          sizeBytes: 611_680,
          sha256: "52d866cdd475875f7290ebea5529fda8dd72c2aec078266860993afe199f98e9"
        ),
        PinnedRadio25G83Pin(
          relativeSubpath: "bluetooth/MT7932_PTB_IzubaA_0.1.0.0_20251021141303.ptx",
          sizeBytes: 198,
          sha256: "2d50c3e4f703f9705c39d050808f33232a5fe3b616e0f3b1444c8b30851656e7"
        ),
      ]
      return Dictionary(uniqueKeysWithValues: entries.map { ($0.relativeSubpath, $0) })
    }()

    /// Authoritative Apple 26B123 (macOS 27.2) Neo MT7932 radio file pins derived
    /// from `Sources/OmarchyFirmwareRecipes/Resources/j700-26B123-ranges.json`
    /// (13 files, explicitly excluding `camera/appleh16camerad`).
    public static let authoritative26B123RadioPins: [String: PinnedRadio25G83Pin] = {
      let entries: [PinnedRadio25G83Pin] = [
        PinnedRadio25G83Pin(
          relativeSubpath: "sunrise/IZUBA_W7932_2.bin",
          sizeBytes: 1_190_852,
          sha256: "b49f3089925ce42b916e43799e3c71d6f0b376b8c271cac642a58083ebf8d0df"
        ),
        PinnedRadio25G83Pin(
          relativeSubpath: "sunrise/IZUBA_WIFI_MT7932_patch_mcu_1_2_hdr.bin",
          sizeBytes: 33_568,
          sha256: "ed4ff92f104f904bb4f2b2b4bf82762b92408d8f07ac95336f6ea77aa7c7e7b9"
        ),
        PinnedRadio25G83Pin(
          relativeSubpath: "sunrise/IZUBA_PPR_MT7932.bin",
          sizeBytes: 412,
          sha256: "5b3193034aed2b73be88dc8074699992a04c0e450d051d52af44489093b9b1e8"
        ),
        PinnedRadio25G83Pin(
          relativeSubpath: "sunrise/IZUBA_wifi.cfg",
          sizeBytes: 1_711,
          sha256: "a5ecba66ff85201406b762460f38ecfc29d5cc6e8a94c64db6795e2fe817842e"
        ),
        PinnedRadio25G83Pin(
          relativeSubpath: "sunrise/IZUBA_db.dat",
          sizeBytes: 140_412,
          sha256: "a2dbccb78b5fc6c75acd94cf020e8e4323a9696fa35762c10bdc4b0492fe819f"
        ),
        PinnedRadio25G83Pin(
          relativeSubpath: "sunrise/IZUBA_TxPwrLimit6G_MT79x1.dat",
          sizeBytes: 16_082_295,
          sha256: "e774fd68c2b4bebfce5d729e63d3ece6513ca65a7350658ea5a0c6d63859cdab"
        ),
        PinnedRadio25G83Pin(
          relativeSubpath: "sunrise/IZUBA_TxPwrLimit_MT79x1.dat",
          sizeBytes: 20_104_839,
          sha256: "03ee51df5231d131c1976f1d2ea7f81a1396988e63a132a318a9893e8ef5ec38"
        ),
        PinnedRadio25G83Pin(
          relativeSubpath: "sunrise/IZUBA_TxPwrLimit_SAR.dat",
          sizeBytes: 153_930,
          sha256: "d8dc9dfff2ad2d1ddf301d892e60c93f476603992f71de9e742194a395ca850d"
        ),
        PinnedRadio25G83Pin(
          relativeSubpath: "sunrise/IZUBA_TxPwrLimit_2gCommonPath.dat",
          sizeBytes: 48_957,
          sha256: "43185e334cb074b9c89b71aa6440d5d22cc45e9d8dc1fdc66c8a4933f2376b6c"
        ),
        PinnedRadio25G83Pin(
          relativeSubpath: "sunrise/IZUBA_TxPwrLimit_SDB.dat",
          sizeBytes: 1_119,
          sha256: "042906f4b23f05d82f211549b22f195a57d3437b137009fda0a0e40935abbfd0"
        ),
        PinnedRadio25G83Pin(
          relativeSubpath: "bluetooth/MT7932B0_OS_TypeB_0.1.44.0_241001003711.bin",
          sizeBytes: 603_360,
          sha256: "01cce2cbcdaf712d0f44472260e4cf1cf129f3abf4be60c035b26a8cf2f7f76e"
        ),
        PinnedRadio25G83Pin(
          relativeSubpath: "bluetooth/MT7932B1_OS_TypeB_2.0.177.0_260706180356.bin",
          sizeBytes: 614_432,
          sha256: "fcbb298658b7c97d6910e612cc33e41fd88967dedbdc9b1721b00124b61f9f68"
        ),
        PinnedRadio25G83Pin(
          relativeSubpath: "bluetooth/MT7932_PTB_IzubaA_0.1.0.0_20251021141303.ptx",
          sizeBytes: 198,
          sha256: "2d50c3e4f703f9705c39d050808f33232a5fe3b616e0f3b1444c8b30851656e7"
        ),
      ]
      return Dictionary(uniqueKeysWithValues: entries.map { ($0.relativeSubpath, $0) })
    }()

    /// Selects the single authoritative pin map matching a Neo radio file set
    /// (`25G83` vs `26B123`), preventing cross-build mixing.
    public static func selectNeoRadioPinMap(
      forSubpaths subpaths: [String],
      default25G83Pins: [String: PinnedRadio25G83Pin]
    ) -> (build: String, pins: [String: PinnedRadio25G83Pin]) {
      if subpaths.contains("sunrise/IZUBA_TxPwrLimit6G_MT79x1.dat")
        || subpaths.contains("bluetooth/MT7932B1_OS_TypeB_2.0.177.0_260706180356.bin")
      {
        return ("26B123", authoritative26B123RadioPins)
      }
      return ("25G83", default25G83Pins)
    }

    public let schemaVersion: Int
    public let host: FirmwareHostMetadata
    public let iscFactory: ISCFactoryCaptureSection
    public let ioregSnapshots: IORegSnapshotsCaptureSection
    public let recoveryInputs: RecoveryInputsCaptureSection
    public let ipswInputs: IPSWInputsCaptureSection
    public let installedSystemWiFi: InstalledSystemWiFiCaptureSection

    enum CodingKeys: String, CaseIterable, CodingKey {
      case schemaVersion = "schema_version"
      case host = "host"
      case iscFactory = "isc_factory"
      case ioregSnapshots = "ioreg_snapshots"
      case recoveryInputs = "recovery_inputs"
      case ipswInputs = "ipsw_inputs"
      case installedSystemWiFi = "installed_system_wifi"
    }

    public init(
      schemaVersion: Int = FirmwareAcquisitionManifest.currentSchemaVersion,
      host: FirmwareHostMetadata,
      iscFactory: ISCFactoryCaptureSection = ISCFactoryCaptureSection(),
      ioregSnapshots: IORegSnapshotsCaptureSection = IORegSnapshotsCaptureSection(),
      recoveryInputs: RecoveryInputsCaptureSection = RecoveryInputsCaptureSection(),
      ipswInputs: IPSWInputsCaptureSection = IPSWInputsCaptureSection(),
      installedSystemWiFi: InstalledSystemWiFiCaptureSection = InstalledSystemWiFiCaptureSection()
    ) {
      self.schemaVersion = schemaVersion
      self.host = host
      self.iscFactory = iscFactory
      self.ioregSnapshots = ioregSnapshots
      self.recoveryInputs = recoveryInputs
      self.ipswInputs = ipswInputs
      self.installedSystemWiFi = installedSystemWiFi
    }

    public init(from decoder: any Decoder) throws {
      try StrictJSONKeyValidator.rejectUnknownKeys(
        from: decoder,
        allowed: Set(CodingKeys.allCases.map(\.rawValue)),
        context: "manifest"
      )
      let container = try decoder.container(keyedBy: CodingKeys.self)
      schemaVersion = try container.decode(Int.self, forKey: .schemaVersion)
      host = try container.decode(FirmwareHostMetadata.self, forKey: .host)
      iscFactory = try container.decode(ISCFactoryCaptureSection.self, forKey: .iscFactory)
      ioregSnapshots = try container.decode(
        IORegSnapshotsCaptureSection.self,
        forKey: .ioregSnapshots
      )
      recoveryInputs = try container.decode(
        RecoveryInputsCaptureSection.self,
        forKey: .recoveryInputs
      )
      ipswInputs = try container.decode(IPSWInputsCaptureSection.self, forKey: .ipswInputs)
      installedSystemWiFi = try container.decode(
        InstalledSystemWiFiCaptureSection.self,
        forKey: .installedSystemWiFi
      )
    }

    /// All files enumerated across every typed section, in deterministic section
    /// order.
    public var allCapturedFiles: [FirmwareCapturedFile] {
      iscFactory.allFiles + ioregSnapshots.allFiles + recoveryInputs.allFiles + ipswInputs.allFiles
        + installedSystemWiFi.files
    }

    /// Deterministically encodes the manifest to canonical sorted-key UTF-8 JSON.
    public func canonicalJSONData() throws -> Data {
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
      var data = try encoder.encode(self)
      data.append(0x0A)
      return data
    }

    /// Validates manifest schema, allowlists, forbidden key rules, authoritative
    /// 25G83 pins, trust object invariants, and byte/file caps without touching
    /// the filesystem.
    public func validateStructure(
      limits: FirmwareCaptureLimits = .default,
      pinned25G83RadioPins: [String: PinnedRadio25G83Pin] =
        FirmwareAcquisitionManifest.authoritative25G83RadioPins
    ) throws {
      guard schemaVersion == Self.currentSchemaVersion else {
        throw FirmwareAcquisitionManifestError.unsupportedSchemaVersion(schemaVersion)
      }
      try Self.validateHostMetadata(host)

      if (!installedSystemWiFi.files.isEmpty || !installedSystemWiFi.wifiAliases.isEmpty)
        && !installedSystemWiFi.sourceVolumeReadOnly
      {
        throw FirmwareAcquisitionManifestError.nonReadOnlySystemWiFiSource
      }

      var seenExactPaths: Set<String> = []
      var seenLowercasePaths: Set<String> = []
      var categoryBytes: [FirmwareCaptureCategory: UInt64] = [:]
      var totalBytes: UInt64 = 0
      var totalCount = 0

      func record(
        _ file: FirmwareCapturedFile,
        expectedCategory: FirmwareCaptureCategory,
        maxFileBytes: UInt64? = nil
      ) throws {
        guard file.category == expectedCategory else {
          throw FirmwareAcquisitionManifestError.categoryMismatch(
            path: file.relativePath,
            expected: expectedCategory,
            actual: file.category
          )
        }
        try Self.validateRelativeBundlePath(
          file.relativePath,
          requiredPrefix: expectedCategory.directoryPrefix
        )
        if Self.isForbiddenKeyPath(file.relativePath) {
          throw FirmwareAcquisitionManifestError.forbiddenKeyFile(file.relativePath)
        }
        guard file.sizeBytes > 0 else {
          throw FirmwareAcquisitionManifestError.emptyCapturedFile(file.relativePath)
        }
        guard Self.isLowercaseSHA256Hex(file.sha256) else {
          throw FirmwareAcquisitionManifestError.invalidSHA256Format(file.relativePath)
        }
        let lower = file.relativePath.lowercased().decomposedStringWithCanonicalMapping
        if !seenExactPaths.insert(file.relativePath).inserted
          || !seenLowercasePaths.insert(lower).inserted
        {
          throw FirmwareAcquisitionManifestError.duplicateCapturedPath(file.relativePath)
        }
        totalCount += 1
        guard totalCount <= limits.maxFileCount else {
          throw FirmwareAcquisitionManifestError.fileCountExceeded(
            count: totalCount,
            limit: limits.maxFileCount
          )
        }
        if let maxFileBytes, file.sizeBytes > maxFileBytes {
          throw FirmwareAcquisitionManifestError.categoryByteLimitExceeded(
            category: expectedCategory,
            bytes: file.sizeBytes,
            limit: maxFileBytes
          )
        }
        let (newCat, catOverflow) = (categoryBytes[expectedCategory] ?? 0).addingReportingOverflow(
          file.sizeBytes
        )
        let catLimit = limits.categoryLimit(for: expectedCategory)
        if catOverflow || newCat > catLimit {
          throw FirmwareAcquisitionManifestError.categoryByteLimitExceeded(
            category: expectedCategory,
            bytes: catOverflow ? UInt64.max : newCat,
            limit: catLimit
          )
        }
        categoryBytes[expectedCategory] = newCat

        let (newTotal, totalOverflow) = totalBytes.addingReportingOverflow(file.sizeBytes)
        if totalOverflow || newTotal > limits.maxTotalBundleBytes {
          throw FirmwareAcquisitionManifestError.totalByteLimitExceeded(
            bytes: totalOverflow ? UInt64.max : newTotal,
            limit: limits.maxTotalBundleBytes
          )
        }
        totalBytes = newTotal
      }

      // 1. iscFactory strict allowlist (carved calibration record only; NEVER raw ISC dumps)
      if let mesaCal = iscFactory.mesaCalibrationRecord {
        guard mesaCal.relativePath == "isc_factory/mesa_calibration.der" else {
          throw FirmwareAcquisitionManifestError.disallowedFileInSection(
            section: "isc_factory.mesa_calibration_record",
            path: mesaCal.relativePath
          )
        }
        try record(
          mesaCal,
          expectedCategory: .iscFactory,
          maxFileBytes: limits.maxFactoryMetadataFileBytes
        )
      }
      if let seal = iscFactory.sealRecord {
        let base = Self.basename(of: seal.relativePath)
        guard seal.relativePath == "isc_factory/factory/\(base)",
          Self.isAllowlistedSealName(base)
        else {
          throw FirmwareAcquisitionManifestError.disallowedFileInSection(
            section: "isc_factory.seal_record",
            path: seal.relativePath
          )
        }
        try record(
          seal,
          expectedCategory: .iscFactory,
          maxFileBytes: limits.maxFactoryMetadataFileBytes
        )
      }
      if let trust = iscFactory.trustObject {
        let base = Self.basename(of: trust.relativePath)
        guard trust.relativePath == "isc_factory/factory/\(base)",
          let suffix = Self.allowlistedTrustObjectDigest(base)
        else {
          throw FirmwareAcquisitionManifestError.disallowedFileInSection(
            section: "isc_factory.trust_object",
            path: trust.relativePath
          )
        }
        guard suffix == trust.sha256 else {
          throw FirmwareAcquisitionManifestError.trustObjectMismatch(
            "trustobject filename digest \(suffix) does not match SHA-256 \(trust.sha256)"
          )
        }
        try record(
          trust,
          expectedCategory: .iscFactory,
          maxFileBytes: limits.maxFactoryMetadataFileBytes
        )
      }
      if let trustCurrent = iscFactory.trustObjectCurrent {
        guard trustCurrent.relativePath == "isc_factory/factory/trustobject-current" else {
          throw FirmwareAcquisitionManifestError.disallowedFileInSection(
            section: "isc_factory.trust_object_current",
            path: trustCurrent.relativePath
          )
        }
        guard let trust = iscFactory.trustObject else {
          throw FirmwareAcquisitionManifestError.trustObjectMismatch(
            "trustobject-current requires a matching named trustobject-<sha256>"
          )
        }
        guard trustCurrent.sha256 == trust.sha256 else {
          throw FirmwareAcquisitionManifestError.trustObjectMismatch(
            "trustobject-current SHA-256 differs from named trustobject"
          )
        }
        try record(
          trustCurrent,
          expectedCategory: .iscFactory,
          maxFileBytes: limits.maxFactoryMetadataFileBytes
        )
      }
      for hmca in iscFactory.hmcaRecords {
        let base = Self.basename(of: hmca.relativePath)
        guard hmca.relativePath == "isc_factory/hmca/\(base)",
          Self.isAllowlistedHmCAName(base)
        else {
          throw FirmwareAcquisitionManifestError.disallowedFileInSection(
            section: "isc_factory.hmca_records",
            path: hmca.relativePath
          )
        }
        try record(
          hmca,
          expectedCategory: .iscFactory,
          maxFileBytes: limits.maxFactoryMetadataFileBytes
        )
      }

      let wave2FactorySpecs: [(FirmwareCapturedFile?, String, String)] = [
        (iscFactory.bwclRecord, "BWCl-", "isc_factory.bwcl_record"),
        (iscFactory.adclRecord, "ADCL-", "isc_factory.adcl_record"),
        (iscFactory.dcfgRecord, "dCfg-", "isc_factory.dcfg_record"),
        (iscFactory.gpcdRecord, "GpCD-", "isc_factory.gpcd_record"),
      ]
      for (entry, prefix, sectionName) in wave2FactorySpecs {
        guard let file = entry else { continue }
        let base = Self.basename(of: file.relativePath)
        guard file.relativePath == "isc_factory/factory/\(base)",
          Self.isAllowlistedWave2FactoryName(base, prefix: prefix)
        else {
          throw FirmwareAcquisitionManifestError.disallowedFileInSection(
            section: sectionName,
            path: file.relativePath
          )
        }
        try record(
          file,
          expectedCategory: .iscFactory,
          maxFileBytes: UInt64(DisplayCalibrationFirmware.maximumRecordBytes)
        )
      }

      // 2. ioregSnapshots
      for plist in [
        ioregSnapshots.chosenPlist,
        ioregSnapshots.exbrightLSCIPlist,
        ioregSnapshots.alsPlist,
        ioregSnapshots.wlanPlist,
        ioregSnapshots.armIOSPI2Plist,
      ].compactMap({ $0 }) {
        let parts = plist.relativePath.split(separator: "/")
        guard parts.count == 2,
          parts[0] == "ioreg_snapshots",
          plist.relativePath.hasSuffix(".plist")
        else {
          throw FirmwareAcquisitionManifestError.disallowedFileInSection(
            section: "ioreg_snapshots",
            path: plist.relativePath
          )
        }
        try record(
          plist,
          expectedCategory: .ioregSnapshot,
          maxFileBytes: limits.maxFactoryMetadataFileBytes
        )
      }
      if let bwc2 = ioregSnapshots.bwc2Record {
        let base = Self.basename(of: bwc2.relativePath)
        guard bwc2.relativePath == "ioreg_snapshots/\(base)",
          Self.isAllowlistedBWC2Name(base)
        else {
          throw FirmwareAcquisitionManifestError.disallowedFileInSection(
            section: "ioreg_snapshots.bwc2_record",
            path: bwc2.relativePath
          )
        }
        try record(
          bwc2,
          expectedCategory: .ioregSnapshot,
          maxFileBytes: limits.maxFactoryMetadataFileBytes
        )
      }

      // 3. recoveryInputs
      for file in recoveryInputs.wifiFiles {
        guard file.relativePath.hasPrefix("recovery_inputs/wifi/"),
          Self.isAllowlistedWiFiRelativePath(file.relativePath)
        else {
          throw FirmwareAcquisitionManifestError.disallowedFileInSection(
            section: "recovery_inputs.wifi_files",
            path: file.relativePath
          )
        }
        try record(
          file,
          expectedCategory: .recoveryInput,
          maxFileBytes: Self.maxPeripheralFileBytes
        )
      }
      for file in recoveryInputs.bluetoothFiles {
        guard file.relativePath.hasPrefix("recovery_inputs/bluetooth/") else {
          throw FirmwareAcquisitionManifestError.disallowedFileInSection(
            section: "recovery_inputs.bluetooth_files",
            path: file.relativePath
          )
        }
        try record(
          file,
          expectedCategory: .recoveryInput,
          maxFileBytes: Self.maxBluetoothFileBytes
        )
      }
      for daemon in recoveryInputs.cameraDaemons {
        guard Self.isAllowlistedCameraDaemonRelativePath(daemon.relativePath) else {
          throw FirmwareAcquisitionManifestError.disallowedFileInSection(
            section: "recovery_inputs.camera_daemons",
            path: daemon.relativePath
          )
        }
        try record(
          daemon,
          expectedCategory: .recoveryInput,
          maxFileBytes: Self.maxPeripheralFileBytes
        )
      }
      for file in recoveryInputs.multitouchFiles {
        guard file.relativePath.hasPrefix("recovery_inputs/multitouch/") else {
          throw FirmwareAcquisitionManifestError.disallowedFileInSection(
            section: "recovery_inputs.multitouch_files",
            path: file.relativePath
          )
        }
        try record(
          file,
          expectedCategory: .recoveryInput,
          maxFileBytes: Self.maxPeripheralFileBytes
        )
      }
      for file in recoveryInputs.kernelFiles {
        guard file.relativePath.hasPrefix("recovery_inputs/kernel/") else {
          throw FirmwareAcquisitionManifestError.disallowedFileInSection(
            section: "recovery_inputs.kernel_files",
            path: file.relativePath
          )
        }
        try record(
          file,
          expectedCategory: .recoveryInput,
          maxFileBytes: Self.maxKernelFileBytes
        )
      }
      for file in recoveryInputs.alsFiles {
        guard file.relativePath.hasPrefix("recovery_inputs/als/") else {
          throw FirmwareAcquisitionManifestError.disallowedFileInSection(
            section: "recovery_inputs.als_files",
            path: file.relativePath
          )
        }
        try record(
          file,
          expectedCategory: .recoveryInput,
          maxFileBytes: limits.maxFactoryMetadataFileBytes
        )
      }
      for file in recoveryInputs.asmediaFiles {
        guard file.relativePath.hasPrefix("recovery_inputs/asmedia/") else {
          throw FirmwareAcquisitionManifestError.disallowedFileInSection(
            section: "recovery_inputs.asmedia_files",
            path: file.relativePath
          )
        }
        try record(
          file,
          expectedCategory: .recoveryInput,
          maxFileBytes: Self.maxASMediaFileBytes
        )
      }

      // 4. ipswInputs
      for file in ipswInputs.fudFirmwareFiles {
        guard file.relativePath.hasPrefix("ipsw_inputs/fud_firmware/"),
          file.relativePath.hasSuffix(".im4p")
        else {
          throw FirmwareAcquisitionManifestError.disallowedFileInSection(
            section: "ipsw_inputs.fud_firmware_files",
            path: file.relativePath
          )
        }
        try record(
          file,
          expectedCategory: .ipswInput,
          maxFileBytes: Self.maxPeripheralFileBytes
        )
      }
      if let kernelcache = ipswInputs.kernelcache {
        let base = Self.basename(of: kernelcache.relativePath)
        guard kernelcache.relativePath == "ipsw_inputs/kernelcache/\(base)",
          base.hasPrefix("kernelcache.")
        else {
          throw FirmwareAcquisitionManifestError.disallowedFileInSection(
            section: "ipsw_inputs.kernelcache",
            path: kernelcache.relativePath
          )
        }
        try record(
          kernelcache,
          expectedCategory: .ipswInput,
          maxFileBytes: Self.maxKernelFileBytes
        )
      }
      let neoSubpaths = ipswInputs.pinnedRadio25G83Files.compactMap { file -> String? in
        guard file.relativePath.hasPrefix("ipsw_inputs/radio_25g83/") else { return nil }
        return String(file.relativePath.dropFirst("ipsw_inputs/radio_25g83/".count))
      }
      let (neoBuild, activeNeoPins) = Self.selectNeoRadioPinMap(
        forSubpaths: neoSubpaths,
        default25G83Pins: pinned25G83RadioPins
      )
      for file in ipswInputs.pinnedRadio25G83Files {
        guard Self.isAllowlistedPinned25G83RelativePath(file.relativePath) else {
          throw FirmwareAcquisitionManifestError.disallowedFileInSection(
            section: "ipsw_inputs.pinned_radio_25g83_files",
            path: file.relativePath
          )
        }
        let subpath = String(file.relativePath.dropFirst("ipsw_inputs/radio_25g83/".count))
        guard let pin = activeNeoPins[subpath] else {
          throw FirmwareAcquisitionManifestError.unpinned25G83RadioFile(
            path: file.relativePath,
            detail: "not in pinned Apple \(neoBuild) radio inventory"
          )
        }
        guard file.sizeBytes == pin.sizeBytes else {
          throw FirmwareAcquisitionManifestError.unpinned25G83RadioFile(
            path: file.relativePath,
            detail: "size \(file.sizeBytes) does not match pinned \(neoBuild) size \(pin.sizeBytes)"
          )
        }
        guard file.sha256 == pin.sha256 else {
          throw FirmwareAcquisitionManifestError.unpinned25G83RadioFile(
            path: file.relativePath,
            detail: "sha256 does not match pinned \(neoBuild) digest"
          )
        }
        try record(file, expectedCategory: .ipswInput)
      }

      if !ipswInputs.audioTuningFiles.isEmpty {
        guard ipswInputs.audioTuningFiles.count <= NativeAudioTuningInputs.maximumFiles else {
          throw FirmwareAcquisitionManifestError.fileCountExceeded(
            count: ipswInputs.audioTuningFiles.count,
            limit: NativeAudioTuningInputs.maximumFiles
          )
        }
        var audioBytes: UInt64 = 0
        var audioPaths = Set<String>()
        for file in ipswInputs.audioTuningFiles {
          guard Self.isAllowlistedAudioTuningRelativePath(file.relativePath) else {
            throw FirmwareAcquisitionManifestError.disallowedFileInSection(
              section: "ipsw_inputs.audio_tuning_files",
              path: file.relativePath
            )
          }
          let (sum, overflow) = audioBytes.addingReportingOverflow(file.sizeBytes)
          if overflow || sum > UInt64(NativeAudioTuningInputs.maximumBytes) {
            throw FirmwareAcquisitionManifestError.categoryByteLimitExceeded(
              category: .ipswInput,
              bytes: overflow ? UInt64.max : sum,
              limit: UInt64(NativeAudioTuningInputs.maximumBytes)
            )
          }
          audioBytes = sum
          audioPaths.insert(file.relativePath)
          try record(file, expectedCategory: .ipswInput)
        }
        let requiredAudio: Set<String> = [
          "ipsw_inputs/audio_tuning/\(NativeAudioTuningInputs.manifestName)",
          "ipsw_inputs/audio_tuning/\(NativeLSM2Lattice.bundleName)",
          "ipsw_inputs/audio_tuning/\(NativeAudioTuningInputs.databaseName)",
        ]
        guard requiredAudio.isSubset(of: audioPaths),
          audioPaths.contains(where: {
            $0.hasPrefix("ipsw_inputs/audio_tuning/Config/AID") && $0.hasSuffix(".plist")
          })
        else {
          throw FirmwareAcquisitionManifestError.disallowedFileInSection(
            section: "ipsw_inputs.audio_tuning_files",
            path: requiredAudio.subtracting(audioPaths).sorted().first ?? "Config/AID*.plist"
          )
        }
      }

      if !ipswInputs.displayCalibrationFiles.isEmpty {
        guard
          ipswInputs.displayCalibrationFiles.count <= NativeDisplayCalibrationInputs.maximumFiles
        else {
          throw FirmwareAcquisitionManifestError.fileCountExceeded(
            count: ipswInputs.displayCalibrationFiles.count,
            limit: NativeDisplayCalibrationInputs.maximumFiles
          )
        }
        var displayBytes: UInt64 = 0
        for file in ipswInputs.displayCalibrationFiles {
          guard Self.isAllowlistedDisplayCalibrationRelativePath(file.relativePath) else {
            throw FirmwareAcquisitionManifestError.disallowedFileInSection(
              section: "ipsw_inputs.display_calibration_files",
              path: file.relativePath
            )
          }
          let (sum, overflow) = displayBytes.addingReportingOverflow(file.sizeBytes)
          if overflow || sum > UInt64(NativeDisplayCalibrationInputs.maximumTotalBytes) {
            throw FirmwareAcquisitionManifestError.categoryByteLimitExceeded(
              category: .ipswInput,
              bytes: overflow ? UInt64.max : sum,
              limit: UInt64(NativeDisplayCalibrationInputs.maximumTotalBytes)
            )
          }
          displayBytes = sum
          try record(
            file,
            expectedCategory: .ipswInput,
            maxFileBytes: UInt64(DisplayCalibrationFirmware.maximumRecordBytes)
          )
        }
      }

      if let dven = ipswInputs.displayVendorCalibration {
        guard dven.relativePath == "ipsw_inputs/display_calibration/dven.im4p" else {
          throw FirmwareAcquisitionManifestError.disallowedFileInSection(
            section: "ipsw_inputs.display_vendor_calibration",
            path: dven.relativePath
          )
        }
        try record(
          dven,
          expectedCategory: .ipswInput,
          maxFileBytes: UInt64(DisplayCalibrationFirmware.maximumRecordBytes)
        )
      }

      if let ispANE = ipswInputs.ispANEFile {
        guard ispANE.relativePath == "ipsw_inputs/isp_ane/ispane.afpp" else {
          throw FirmwareAcquisitionManifestError.disallowedFileInSection(
            section: "ipsw_inputs.isp_ane_file",
            path: ispANE.relativePath
          )
        }
        try record(
          ispANE,
          expectedCategory: .ipswInput,
          maxFileBytes: UInt64(NativeISPANEInputs.maximumBytes)
        )
      }

      if !ipswInputs.centauriFiles.isEmpty {
        let expectedTicket = "ipsw_inputs/centauri/centauri.\(host.deviceClass).im4m"
        let expectedSet: Set<String> = ["ipsw_inputs/centauri/ftab.bin", expectedTicket]
        let actualSet = Set(ipswInputs.centauriFiles.map(\.relativePath))
        guard ipswInputs.centauriFiles.count == 2, actualSet == expectedSet else {
          throw FirmwareAcquisitionManifestError.disallowedFileInSection(
            section: "ipsw_inputs.centauri_files",
            path: ipswInputs.centauriFiles.first?.relativePath ?? "centauri_files"
          )
        }
        for file in ipswInputs.centauriFiles {
          let limit =
            file.relativePath == expectedTicket
            ? UInt64(CentauriFirmware.maximumTicketBytes)
            : UInt64(CentauriFirmware.maximumBytes)
          try record(file, expectedCategory: .ipswInput, maxFileBytes: limit)
        }
      }

      if let touch = ipswInputs.touchscreenFirmware {
        guard touch.relativePath == "ipsw_inputs/touchscreen/touch_asic_fw.im4p" else {
          throw FirmwareAcquisitionManifestError.disallowedFileInSection(
            section: "ipsw_inputs.touchscreen_firmware",
            path: touch.relativePath
          )
        }
        try record(
          touch,
          expectedCategory: .ipswInput,
          maxFileBytes: 64 << 20
        )
      }

      // 5. installedSystemWiFi
      for file in installedSystemWiFi.files {
        guard Self.isAllowlistedWiFiRelativePath(file.relativePath) else {
          throw FirmwareAcquisitionManifestError.disallowedFileInSection(
            section: "installed_system_wifi.files",
            path: file.relativePath
          )
        }
        try record(
          file,
          expectedCategory: .installedSystemWiFi,
          maxFileBytes: Self.maxPeripheralFileBytes
        )
      }

      // 6. Wi-Fi alias metadata validation (confined relative links, zero symlinks on disk).
      let recoveryWiFiSubpaths = Set(
        recoveryInputs.wifiFiles.compactMap { file -> String? in
          let prefix = "recovery_inputs/wifi/"
          guard file.relativePath.hasPrefix(prefix) else { return nil }
          return String(file.relativePath.dropFirst(prefix.count))
        }
      )
      try Self.validateWiFiAliases(
        recoveryInputs.wifiAliases,
        section: "recovery_inputs.wifi_aliases",
        regularSubpaths: recoveryWiFiSubpaths,
        limit: limits.maxWiFiAliasCount
      )

      let systemWiFiSubpaths = Set(
        installedSystemWiFi.files.compactMap { file -> String? in
          let prefix = "installed_system_wifi/"
          guard file.relativePath.hasPrefix(prefix) else { return nil }
          return String(file.relativePath.dropFirst(prefix.count))
        }
      )
      try Self.validateWiFiAliases(
        installedSystemWiFi.wifiAliases,
        section: "installed_system_wifi.wifi_aliases",
        regularSubpaths: systemWiFiSubpaths,
        limit: limits.maxWiFiAliasCount
      )
    }

    static func validateWiFiAliases(
      _ aliases: [String: String],
      section: String,
      regularSubpaths: Set<String>,
      limit: Int
    ) throws {
      guard aliases.count <= limit else {
        throw FirmwareAcquisitionManifestError.wifiAliasCountExceeded(
          section: section,
          count: aliases.count,
          limit: limit
        )
      }
      guard !aliases.isEmpty else { return }

      var seenLowerRegular = Set<String>()
      for sub in regularSubpaths {
        seenLowerRegular.insert(sub.lowercased().decomposedStringWithCanonicalMapping)
      }
      var seenLowerAliases = Set<String>()

      func hasControlOrBackslash(_ value: String) -> Bool {
        value.unicodeScalars.contains { $0.value < 32 || $0.value == 127 || $0 == "\\" }
      }

      for alias in aliases.keys.sorted() {
        let target = aliases[alias] ?? ""
        guard !alias.isEmpty,
          alias.utf8.count <= 1_024,
          !alias.hasPrefix("/"),
          !alias.hasSuffix("/"),
          !alias.contains("//"),
          !hasControlOrBackslash(alias)
        else {
          throw FirmwareAcquisitionManifestError.invalidWiFiAlias(
            section: section,
            alias: alias,
            target: target,
            detail: "invalid alias path syntax"
          )
        }
        let aliasParts = alias.split(separator: "/", omittingEmptySubsequences: false).map(
          String.init)
        guard
          aliasParts.allSatisfy({
            !$0.isEmpty && $0.utf8.count <= 255 && $0 != "." && $0 != ".." && !$0.hasPrefix(".")
          })
        else {
          throw FirmwareAcquisitionManifestError.invalidWiFiAlias(
            section: section,
            alias: alias,
            target: target,
            detail: "unsafe alias path component"
          )
        }
        guard !isForbiddenKeyPath(alias), isAllowlistedWiFiRelativePath(alias) else {
          throw FirmwareAcquisitionManifestError.invalidWiFiAlias(
            section: section,
            alias: alias,
            target: target,
            detail: "alias path is not allowlisted"
          )
        }

        let lowerAlias = alias.lowercased().decomposedStringWithCanonicalMapping
        if regularSubpaths.contains(alias) || seenLowerRegular.contains(lowerAlias) {
          throw FirmwareAcquisitionManifestError.invalidWiFiAlias(
            section: section,
            alias: alias,
            target: target,
            detail: "alias collides with regular Wi-Fi file"
          )
        }
        if !seenLowerAliases.insert(lowerAlias).inserted {
          throw FirmwareAcquisitionManifestError.invalidWiFiAlias(
            section: section,
            alias: alias,
            target: target,
            detail: "duplicate case-folded alias path"
          )
        }

        guard !target.isEmpty,
          target.utf8.count <= 1_024,
          !target.hasPrefix("/"),
          !target.hasSuffix("/"),
          !target.contains("//"),
          !hasControlOrBackslash(target),
          !isForbiddenKeyPath(target)
        else {
          throw FirmwareAcquisitionManifestError.invalidWiFiAlias(
            section: section,
            alias: alias,
            target: target,
            detail: "invalid target path syntax"
          )
        }
        let targetParts = target.split(separator: "/", omittingEmptySubsequences: false).map(
          String.init)
        guard targetParts.allSatisfy({ !$0.isEmpty && $0.utf8.count <= 255 }) else {
          throw FirmwareAcquisitionManifestError.invalidWiFiAlias(
            section: section,
            alias: alias,
            target: target,
            detail: "unsafe target path component"
          )
        }
        var stack = Array(aliasParts.dropLast())
        for comp in targetParts {
          if comp == "." { continue }
          if comp == ".." {
            guard !stack.isEmpty else {
              throw FirmwareAcquisitionManifestError.invalidWiFiAlias(
                section: section,
                alias: alias,
                target: target,
                detail: "target escapes Wi-Fi root"
              )
            }
            stack.removeLast()
          } else {
            stack.append(comp)
          }
        }
        guard !stack.isEmpty, !isForbiddenKeyPath(stack.joined(separator: "/")) else {
          throw FirmwareAcquisitionManifestError.invalidWiFiAlias(
            section: section,
            alias: alias,
            target: target,
            detail: "target resolves to Wi-Fi root or forbidden key path"
          )
        }
      }

      let maxHops = 16
      for start in aliases.keys.sorted() {
        var current = start
        var visited = Set<String>()
        var hops = 0
        while true {
          guard visited.insert(current).inserted else {
            throw FirmwareAcquisitionManifestError.invalidWiFiAlias(
              section: section,
              alias: start,
              target: aliases[start] ?? "",
              detail: "alias cycle detected"
            )
          }
          guard let nextTarget = aliases[current] else {
            break
          }
          hops += 1
          guard hops <= maxHops else {
            throw FirmwareAcquisitionManifestError.invalidWiFiAlias(
              section: section,
              alias: start,
              target: aliases[start] ?? "",
              detail: "alias hop limit (\(maxHops)) exceeded"
            )
          }
          var stack = current.split(separator: "/").dropLast().map(String.init)
          for comp in nextTarget.split(separator: "/", omittingEmptySubsequences: false) {
            if comp.isEmpty || comp == "." { continue }
            if comp == ".." {
              guard !stack.isEmpty else {
                throw FirmwareAcquisitionManifestError.invalidWiFiAlias(
                  section: section,
                  alias: start,
                  target: nextTarget,
                  detail: "alias chain escapes Wi-Fi root"
                )
              }
              stack.removeLast()
            } else {
              stack.append(String(comp))
            }
          }
          guard !stack.isEmpty else {
            throw FirmwareAcquisitionManifestError.invalidWiFiAlias(
              section: section,
              alias: start,
              target: nextTarget,
              detail: "alias chain resolves to Wi-Fi root"
            )
          }
          current = stack.joined(separator: "/")
        }
      }
    }

    /// Strictly validates an on-disk firmware acquisition bundle at `bundleURL`
    /// using descriptor-relative `O_NOFOLLOW | O_NONBLOCK`, `S_IFREG`,
    /// `st_nlink == 1`, `st_dev` containment, `0700` dir / `0600` file modes,
    /// per-category and total byte caps, exact SHA-256 verification of every
    /// listed file, strict carved Mesa calibration envelope validation,
    /// authoritative 25G83 pin verification, and rejection of unlisted/extra
    /// entries or forbidden keys.
    public static func validateBundle(
      at bundleURL: URL,
      expectedOwner: uid_t = geteuid(),
      limits: FirmwareCaptureLimits = .default,
      pinned25G83RadioPins: [String: PinnedRadio25G83Pin] =
        FirmwareAcquisitionManifest.authoritative25G83RadioPins
    ) throws -> AcquiredFirmwareBundle {
      let (bundle, rootFD) = try validateBundleWithPinnedRoot(
        at: bundleURL,
        expectedOwner: expectedOwner,
        limits: limits,
        pinned25G83RadioPins: pinned25G83RadioPins
      )
      Darwin.close(rootFD)
      return bundle
    }

    /// Validates an on-disk firmware acquisition bundle and returns BOTH the
    /// validated `AcquiredFirmwareBundle` AND the already-opened, validated
    /// `rootFD` so callers can read bundle entries descriptor-relative with
    /// zero subsequent path reopens. Caller owns closing `rootFD` on success.
    static func validateBundleWithPinnedRoot(
      at bundleURL: URL,
      expectedOwner: uid_t = geteuid(),
      limits: FirmwareCaptureLimits = .default,
      pinned25G83RadioPins: [String: PinnedRadio25G83Pin] =
        FirmwareAcquisitionManifest.authoritative25G83RadioPins
    ) throws -> (bundle: AcquiredFirmwareBundle, rootFD: Int32) {
      let canonicalBundleURL = try FirmwareBundlePOSIX.validateNoSymlinkAncestors(
        for: bundleURL,
        leafMustExist: true
      )
      let rootFD = try FirmwareBundlePOSIX.openValidatedPrivateDirectory(
        at: canonicalBundleURL,
        expectedOwner: expectedOwner
      )
      var transferOwnership = false
      defer {
        if !transferOwnership {
          Darwin.close(rootFD)
        }
      }

      var rootStat = stat()
      guard fstat(rootFD, &rootStat) == 0 else {
        throw FirmwareAcquisitionManifestError.ioError(
          path: canonicalBundleURL.path,
          errno: errno
        )
      }
      let rootDev = rootStat.st_dev

      // Read and strictly decode acquisition-manifest.json via descriptor-relative O_NOFOLLOW.
      let manifestFD = openat(
        rootFD,
        manifestFileName,
        O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
      )
      guard manifestFD >= 0 else {
        if errno == ELOOP {
          throw FirmwareAcquisitionManifestError.symlinkEncountered(manifestFileName)
        }
        if errno == ENOENT {
          throw FirmwareAcquisitionManifestError.missingManifest
        }
        throw FirmwareAcquisitionManifestError.ioError(path: manifestFileName, errno: errno)
      }
      defer { Darwin.close(manifestFD) }

      var manifestStat = stat()
      guard fstat(manifestFD, &manifestStat) == 0 else {
        throw FirmwareAcquisitionManifestError.ioError(path: manifestFileName, errno: errno)
      }
      try FirmwareBundlePOSIX.validateRegularFileStat(
        manifestStat,
        relativePath: manifestFileName,
        expectedOwner: expectedOwner,
        expectedDevice: rootDev
      )
      guard manifestStat.st_size > 0 else {
        throw FirmwareAcquisitionManifestError.invalidManifestJSON("manifest is empty")
      }
      if UInt64(manifestStat.st_size) > limits.maxManifestBytes {
        throw FirmwareAcquisitionManifestError.manifestTooLarge(UInt64(manifestStat.st_size))
      }

      let (manifestData, manifestSHA) = try FirmwareBundlePOSIX.readBoundedFileAndHash(
        fd: manifestFD,
        relativePath: manifestFileName,
        maxBytes: limits.maxManifestBytes
      )
      try StrictJSONKeyValidator.rejectDuplicateKeys(in: manifestData)

      let manifest: FirmwareAcquisitionManifest
      do {
        manifest = try JSONDecoder().decode(FirmwareAcquisitionManifest.self, from: manifestData)
      } catch let error as FirmwareAcquisitionManifestError {
        throw error
      } catch {
        throw FirmwareAcquisitionManifestError.invalidManifestJSON(error.localizedDescription)
      }

      try manifest.validateStructure(limits: limits, pinned25G83RadioPins: pinned25G83RadioPins)

      var expectedByPath: [String: FirmwareCapturedFile] = [:]
      for file in manifest.allCapturedFiles {
        expectedByPath[file.relativePath] = file
      }
      let mesaCalibrationPath = manifest.iscFactory.mesaCalibrationRecord?.relativePath

      var visitedPaths: Set<String> = []
      var seenInodes: Set<FirmwareBundlePOSIX.FileIdentity> = [
        FirmwareBundlePOSIX.FileIdentity(dev: manifestStat.st_dev, ino: manifestStat.st_ino)
      ]
      var observedCategoryBytes: [FirmwareCaptureCategory: UInt64] = [:]
      var observedTotalBytes: UInt64 = 0

      func walkDirectory(dirFD: Int32, relativePrefix: String) throws -> Int {
        let dupFD = dup(dirFD)
        guard dupFD >= 0 else {
          throw FirmwareAcquisitionManifestError.ioError(
            path: relativePrefix.isEmpty ? "." : relativePrefix,
            errno: errno
          )
        }
        guard let dirStream = fdopendir(dupFD) else {
          let err = errno
          Darwin.close(dupFD)
          throw FirmwareAcquisitionManifestError.ioError(
            path: relativePrefix.isEmpty ? "." : relativePrefix,
            errno: err
          )
        }
        defer { closedir(dirStream) }

        var childNames: [String] = []
        while true {
          errno = 0
          guard let entryPtr = readdir(dirStream) else {
            if errno != 0 {
              throw FirmwareAcquisitionManifestError.ioError(
                path: relativePrefix.isEmpty ? "." : relativePrefix,
                errno: errno
              )
            }
            break
          }
          let name = withUnsafePointer(to: entryPtr.pointee.d_name) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXNAMLEN) + 1) {
              String(cString: $0)
            }
          }
          if name == "." || name == ".." {
            continue
          }
          childNames.append(name)
        }
        childNames.sort()

        var regularFilesSeenHere = 0
        for name in childNames {
          let relPath = relativePrefix.isEmpty ? name : "\(relativePrefix)/\(name)"
          if relativePrefix.isEmpty && name == manifestFileName {
            continue
          }
          if isForbiddenKeyPath(relPath) {
            throw FirmwareAcquisitionManifestError.forbiddenKeyFile(relPath)
          }

          var childLstat = stat()
          guard fstatat(dirFD, name, &childLstat, AT_SYMLINK_NOFOLLOW) == 0 else {
            throw FirmwareAcquisitionManifestError.ioError(path: relPath, errno: errno)
          }
          let fileType = childLstat.st_mode & S_IFMT
          if fileType == S_IFLNK {
            throw FirmwareAcquisitionManifestError.symlinkEncountered(relPath)
          }
          if fileType == S_IFDIR {
            let subFD = openat(
              dirFD,
              name,
              O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
            )
            guard subFD >= 0 else {
              if errno == ELOOP {
                throw FirmwareAcquisitionManifestError.symlinkEncountered(relPath)
              }
              throw FirmwareAcquisitionManifestError.ioError(path: relPath, errno: errno)
            }
            defer { Darwin.close(subFD) }

            var subStat = stat()
            guard fstat(subFD, &subStat) == 0 else {
              throw FirmwareAcquisitionManifestError.ioError(path: relPath, errno: errno)
            }
            guard (subStat.st_mode & S_IFMT) == S_IFDIR else {
              throw FirmwareAcquisitionManifestError.nonRegularFile(relPath)
            }
            guard subStat.st_uid == expectedOwner else {
              throw FirmwareAcquisitionManifestError.unexpectedOwner(
                path: relPath,
                expected: expectedOwner,
                actual: subStat.st_uid
              )
            }
            guard subStat.st_dev == rootDev else {
              throw FirmwareAcquisitionManifestError.crossDeviceBoundary(relPath)
            }
            let dirMode = UInt16(subStat.st_mode & 0o7777)
            guard dirMode == 0o700 else {
              throw FirmwareAcquisitionManifestError.unsafeDirectoryPermissions(
                path: relPath,
                mode: dirMode
              )
            }
            let nestedCount = try walkDirectory(dirFD: subFD, relativePrefix: relPath)
            if nestedCount == 0 {
              throw FirmwareAcquisitionManifestError.emptyUnlistedDirectory(relPath)
            }
            regularFilesSeenHere += nestedCount
          } else if fileType == S_IFREG {
            guard let expected = expectedByPath[relPath] else {
              throw FirmwareAcquisitionManifestError.unlistedBundleEntry(relPath)
            }
            let fileFD = openat(
              dirFD,
              name,
              O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
            )
            guard fileFD >= 0 else {
              if errno == ELOOP {
                throw FirmwareAcquisitionManifestError.symlinkEncountered(relPath)
              }
              throw FirmwareAcquisitionManifestError.ioError(path: relPath, errno: errno)
            }
            defer { Darwin.close(fileFD) }

            var fileStat = stat()
            guard fstat(fileFD, &fileStat) == 0 else {
              throw FirmwareAcquisitionManifestError.ioError(path: relPath, errno: errno)
            }
            try FirmwareBundlePOSIX.validateRegularFileStat(
              fileStat,
              relativePath: relPath,
              expectedOwner: expectedOwner,
              expectedDevice: rootDev
            )
            let identity = FirmwareBundlePOSIX.FileIdentity(
              dev: fileStat.st_dev,
              ino: fileStat.st_ino
            )
            guard seenInodes.insert(identity).inserted else {
              throw FirmwareAcquisitionManifestError.duplicateInode(relPath)
            }
            let statSize = UInt64(fileStat.st_size)
            guard statSize == expected.sizeBytes else {
              throw FirmwareAcquisitionManifestError.sizeMismatch(
                path: relPath,
                expected: expected.sizeBytes,
                actual: statSize
              )
            }

            let actualBytes: UInt64
            let actualSHA: String
            if relPath == mesaCalibrationPath {
              let (calData, digest) = try FirmwareBundlePOSIX.readBoundedFileAndHash(
                fd: fileFD,
                relativePath: relPath,
                maxBytes: expected.sizeBytes
              )
              actualBytes = UInt64(calData.count)
              actualSHA = digest
              try MesaCalibrationCarver.validateCalibrationBlob(calData)
            } else {
              (actualBytes, actualSHA) = try FirmwareBundlePOSIX.streamHashBoundedFile(
                fd: fileFD,
                relativePath: relPath,
                maxBytes: expected.sizeBytes
              )
            }
            guard actualBytes == expected.sizeBytes else {
              throw FirmwareAcquisitionManifestError.sizeMismatch(
                path: relPath,
                expected: expected.sizeBytes,
                actual: actualBytes
              )
            }
            guard actualSHA == expected.sha256 else {
              throw FirmwareAcquisitionManifestError.digestMismatch(
                path: relPath,
                expected: expected.sha256,
                actual: actualSHA
              )
            }

            let catLimit = limits.categoryLimit(for: expected.category)
            let (newCat, catOverflow) = (observedCategoryBytes[expected.category] ?? 0)
              .addingReportingOverflow(actualBytes)
            if catOverflow || newCat > catLimit {
              throw FirmwareAcquisitionManifestError.categoryByteLimitExceeded(
                category: expected.category,
                bytes: catOverflow ? UInt64.max : newCat,
                limit: catLimit
              )
            }
            observedCategoryBytes[expected.category] = newCat

            let (newTotal, totalOverflow) = observedTotalBytes.addingReportingOverflow(actualBytes)
            if totalOverflow || newTotal > limits.maxTotalBundleBytes {
              throw FirmwareAcquisitionManifestError.totalByteLimitExceeded(
                bytes: totalOverflow ? UInt64.max : newTotal,
                limit: limits.maxTotalBundleBytes
              )
            }
            observedTotalBytes = newTotal
            visitedPaths.insert(relPath)
            regularFilesSeenHere += 1
          } else {
            throw FirmwareAcquisitionManifestError.nonRegularFile(relPath)
          }
        }
        return regularFilesSeenHere
      }

      _ = try walkDirectory(dirFD: rootFD, relativePrefix: "")

      for path in expectedByPath.keys.sorted() where !visitedPaths.contains(path) {
        throw FirmwareAcquisitionManifestError.missingBundleFile(path)
      }

      let validated = AcquiredFirmwareBundle(
        bundleDirectoryURL: canonicalBundleURL,
        manifest: manifest,
        manifestSHA256: manifestSHA,
        totalBytes: observedTotalBytes
      )
      transferOwnership = true
      return (validated, rootFD)
    }

    // MARK: - Allowlists, Denylists, and Path Validators

    /// Returns true if any component of `path` names a forbidden device-private
    /// key or SEP secret record (`MSRk-*`, `root_key`, `private_key`, `sep`, etc.).
    public static func isForbiddenKeyPath(_ path: String) -> Bool {
      let components = path.split(separator: "/").map { String($0).lowercased() }
      let forbiddenSubstrings = [
        "msrk",
        "root_key",
        "root-key",
        "rootkey",
        "private_key",
        "private-key",
        "privatekey",
        "secret_key",
        "secret-key",
        "sep_key",
        "sep-key",
        "sepkey",
        "id_rsa",
        "id_ed25519",
      ]
      for component in components {
        if component == "sep" || component.hasPrefix("sep-") || component.hasPrefix("sep_")
          || component.hasSuffix(".pem") || component.hasSuffix(".p12")
          || component.hasSuffix(".key")
        {
          return true
        }
        for token in forbiddenSubstrings where component.contains(token) {
          return true
        }
      }
      return false
    }

    public static func isAllowlistedSealName(_ name: String) -> Bool {
      guard name.hasPrefix("seal-"),
        !name.hasSuffix("-current"),
        name.count > "seal-".count,
        name.count <= 128,
        !isForbiddenKeyPath(name)
      else {
        return false
      }
      return isSafeFilenameCharacters(name)
    }

    /// Returns the 64-char lowercase hex digest if `name` is `trustobject-<64hex>`.
    public static func allowlistedTrustObjectDigest(_ name: String) -> String? {
      guard name.hasPrefix("trustobject-") else {
        return nil
      }
      let suffix = String(name.dropFirst("trustobject-".count)).lowercased()
      guard isLowercaseSHA256Hex(suffix) else {
        return nil
      }
      return suffix
    }

    public static func isAllowlistedBWC2Name(_ name: String) -> Bool {
      guard name.hasPrefix("BWC2-"),
        !name.hasSuffix("-current"),
        name.count > "BWC2-".count,
        name.count <= 128,
        !isForbiddenKeyPath(name)
      else {
        return false
      }
      return isSafeFilenameCharacters(name)
    }

    public static func isAllowlistedHmCAName(_ name: String) -> Bool {
      guard name.hasPrefix("HmCA"),
        name.count > "HmCA".count,
        name.count <= 128,
        !isForbiddenKeyPath(name)
      else {
        return false
      }
      return isSafeFilenameCharacters(name)
    }

    public static func isAllowlistedCameraDaemonRelativePath(_ relativePath: String) -> Bool {
      let parts = relativePath.split(separator: "/").map(String.init)
      // Canonical layout: recovery_inputs/usr/{sbin|libexec}/{appleh13camerad|appleh16camerad}
      guard parts.count == 4,
        parts[0] == FirmwareCaptureCategory.recoveryInput.directoryPrefix,
        parts[1] == "usr",
        parts[2] == "sbin" || parts[2] == "libexec",
        CompiledHardwareCapabilityCeiling.isAllowedCameraDaemon(parts[3])
      else {
        return false
      }
      return true
    }

    public static func isAllowlistedWiFiRelativePath(_ relativePath: String) -> Bool {
      let allowedExtensions: Set<String> = ["trx", "txt", "clmb", "txcb", "sig"]
      let parts = relativePath.split(separator: "/").map(String.init)
      guard let fileName = parts.last,
        !parts.contains("perf"),
        !parts.contains("assert"),
        !fileName.contains("_gen"),
        let dotIdx = fileName.lastIndex(of: ".")
      else {
        return false
      }
      let ext = String(fileName[fileName.index(after: dotIdx)...])
      return allowedExtensions.contains(ext)
    }

    public static func isAllowlistedPinned25G83RelativePath(_ relativePath: String) -> Bool {
      let parts = relativePath.split(separator: "/").map(String.init)
      // Canonical layout: ipsw_inputs/radio_25g83/{sunrise|bluetooth}/<filename>
      guard parts.count == 4,
        parts[0] == FirmwareCaptureCategory.ipswInput.directoryPrefix,
        parts[1] == "radio_25g83",
        parts[2] == "sunrise" || parts[2] == "bluetooth",
        isSafeFilenameCharacters(parts[3]),
        !isForbiddenKeyPath(parts[3])
      else {
        return false
      }
      return true
    }

    public var hasWave2SwiftOnlySections: Bool {
      !ipswInputs.audioTuningFiles.isEmpty
        || !ipswInputs.displayCalibrationFiles.isEmpty
        || ipswInputs.displayVendorCalibration != nil
        || ipswInputs.ispANEFile != nil
        || !ipswInputs.centauriFiles.isEmpty
        || ipswInputs.touchscreenFirmware != nil
        || iscFactory.bwclRecord != nil
        || iscFactory.adclRecord != nil
        || iscFactory.dcfgRecord != nil
        || iscFactory.gpcdRecord != nil
    }

    public static func isAllowlistedWave2FactoryName(_ name: String, prefix: String) -> Bool {
      guard name.hasPrefix(prefix),
        !name.hasSuffix("-current"),
        !name.hasPrefix("."),
        name.count > prefix.count,
        name.count <= 128,
        !isForbiddenKeyPath(name)
      else {
        return false
      }
      return isSafeFilenameCharacters(name)
    }

    public static func isAllowlistedDisplayCalibrationRelativePath(_ relativePath: String) -> Bool {
      let prefix = "ipsw_inputs/display_calibration/"
      guard relativePath.hasPrefix(prefix),
        (try? validateRelativeBundlePath(
          relativePath,
          requiredPrefix: FirmwareCaptureCategory.ipswInput.directoryPrefix
        )) != nil,
        !isForbiddenKeyPath(relativePath)
      else {
        return false
      }
      let subpath = String(relativePath.dropFirst(prefix.count))
      return NativeDisplayCalibrationInputs.isAllowedFileName(subpath)
    }

    public static func isAllowlistedCentauriRelativePath(
      _ relativePath: String,
      deviceClass: String
    ) -> Bool {
      relativePath == "ipsw_inputs/centauri/ftab.bin"
        || relativePath == "ipsw_inputs/centauri/centauri.\(deviceClass).im4m"
    }

    public static func isAllowlistedAudioTuningRelativePath(_ relativePath: String) -> Bool {
      let prefix = "ipsw_inputs/audio_tuning/"
      guard relativePath.hasPrefix(prefix),
        (try? validateRelativeBundlePath(
          relativePath,
          requiredPrefix: FirmwareCaptureCategory.ipswInput.directoryPrefix
        )) != nil,
        !isForbiddenKeyPath(relativePath)
      else {
        return false
      }
      let subpath = String(relativePath.dropFirst(prefix.count))
      return NativeAudioTuningInputs.admittedBundlePath(subpath)
    }

    public static func isLowercaseSHA256Hex(_ value: String) -> Bool {
      let bytes = Array(value.utf8)
      guard bytes.count == 64 else { return false }
      return bytes.allSatisfy { b in
        (b >= 48 && b <= 57) || (b >= 97 && b <= 102)
      }
    }

    static func validateHostMetadata(_ host: FirmwareHostMetadata) throws {
      let deviceClassBytes = Array(host.deviceClass.utf8)
      guard (2...32).contains(deviceClassBytes.count),
        let first = deviceClassBytes.first,
        first >= 97 && first <= 122,
        deviceClassBytes.allSatisfy({ ($0 >= 97 && $0 <= 122) || ($0 >= 48 && $0 <= 57) })
      else {
        throw FirmwareAcquisitionManifestError.invalidHostMetadata("device_class")
      }
      guard (3...64).contains(host.deviceIdentifier.utf8.count),
        host.deviceIdentifier.utf8.allSatisfy({
          ($0 >= 97 && $0 <= 122) || ($0 >= 48 && $0 <= 57) || $0 == 44 || $0 == 45 || $0 == 95
        }),
        host.deviceIdentifier.contains(",")
      else {
        throw FirmwareAcquisitionManifestError.invalidHostMetadata("device_identifier")
      }
      guard HardwareProfileValidation.isChipIdentifier(host.chipID) else {
        throw FirmwareAcquisitionManifestError.invalidHostMetadata("chip_id")
      }
      guard HardwareProfileValidation.isDottedNumericVersion(host.macOSVersion) else {
        throw FirmwareAcquisitionManifestError.invalidHostMetadata("macos_version")
      }
      guard HardwareProfileValidation.isSFRVersion(host.sfrVersion) else {
        throw FirmwareAcquisitionManifestError.invalidHostMetadata("sfr_version")
      }
      let requiredSet = Set(host.requiredPeripherals)
      let optionalSet = Set(host.optionalPeripherals)
      guard requiredSet.count == host.requiredPeripherals.count else {
        throw FirmwareAcquisitionManifestError.invalidHostMetadata("duplicate required_peripherals")
      }
      guard optionalSet.count == host.optionalPeripherals.count else {
        throw FirmwareAcquisitionManifestError.invalidHostMetadata("duplicate optional_peripherals")
      }
      guard requiredSet.isDisjoint(with: optionalSet) else {
        throw FirmwareAcquisitionManifestError.invalidHostMetadata(
          "required_peripherals and optional_peripherals must be disjoint"
        )
      }
    }

    static func validateRelativeBundlePath(
      _ path: String,
      requiredPrefix: String? = nil
    ) throws {
      guard !path.isEmpty,
        path.utf8.count <= 1_024,
        !path.hasPrefix("/"),
        !path.hasSuffix("/"),
        !path.contains("\\"),
        !path.contains("//"),
        path != manifestFileName,
        path.utf8.allSatisfy({ $0 >= 0x20 && $0 != 0x7F })
      else {
        throw FirmwareAcquisitionManifestError.invalidCapturedFilePath(path)
      }
      let parts = path.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
      guard parts.count >= 2 else {
        throw FirmwareAcquisitionManifestError.invalidCapturedFilePath(path)
      }
      for part in parts {
        guard !part.isEmpty,
          part.utf8.count <= 255,
          part != ".",
          part != "..",
          !part.hasPrefix(".")
        else {
          throw FirmwareAcquisitionManifestError.invalidCapturedFilePath(path)
        }
      }
      if let requiredPrefix, parts.first != requiredPrefix {
        throw FirmwareAcquisitionManifestError.invalidCapturedFilePath(path)
      }
    }

    private static func isSafeFilenameCharacters(_ name: String) -> Bool {
      !name.isEmpty
        && !name.hasPrefix(".")
        && name.utf8.allSatisfy { b in
          (b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122)
            || b == 45 || b == 46 || b == 95
        }
    }

    private static func basename(of relativePath: String) -> String {
      relativePath.split(separator: "/").last.map(String.init) ?? ""
    }
  }

  // MARK: - Pure-Swift Mesa Calibration Carver & Envelope Verifier (B1)

  /// Extracts and validates ONLY signed `FSC2` (`IMG4`) or `FSCl` (`comb`)
  /// Mesa calibration records from an in-memory `Apple_APFS_ISC` scan so raw
  /// ISC partition dumps and device-private `MSRk-*` root keys NEVER cross the
  /// acquisition seam onto disk.
  public enum MesaCalibrationCarver {
    public static let maxCalibrationBytes = 16 * 1_024 * 1_024

    private struct DERElement {
      let tag: UInt8
      let contentStart: Int
      let end: Int
    }

    /// Carves the single distinct signed `FSC2` `IMG4` or `FSCl` `comb`
    /// calibration record from `container` (matching `omarchy_mesa.py:236-326`).
    public static func extractSingleCalibration(from container: Data) throws -> Data {
      let bytes = [UInt8](container)
      var found: Set<Data> = []
      found.formUnion(findFSC2IMG4(in: bytes))
      found.formUnion(findFSClComb(in: bytes))
      guard found.count == 1, let sole = found.first else {
        throw FirmwareAcquisitionManifestError.invalidMesaCalibrationRecord(
          "expected one signed FSCl/FSC2 calibration, found \(found.count)"
        )
      }
      try validateCalibrationBlob(sole)
      return sole
    }

    /// Validates that `data` is EXACTLY one complete `FSC2` `IMG4` or `FSCl`
    /// `comb` calibration record with zero leading/trailing bytes and NOT an
    /// `MSRk` or whole-partition payload.
    public static func validateCalibrationBlob(_ data: Data) throws {
      guard !data.isEmpty, data.count <= maxCalibrationBytes else {
        throw FirmwareAcquisitionManifestError.invalidMesaCalibrationRecord(
          "calibration size out of bounds"
        )
      }
      let bytes = [UInt8](data)
      guard let outer = parseTLV(bytes, at: 0), outer.tag == 0x30, outer.end == bytes.count else {
        throw FirmwareAcquisitionManifestError.invalidMesaCalibrationRecord(
          "mesa_calibration.der is not a single complete DER SEQUENCE"
        )
      }
      if isStandaloneFSC2IMG4(bytes, start: 0, outer: outer) {
        return
      }
      if isCompleteFSClComb(bytes, start: 0, outer: outer) {
        return
      }
      throw FirmwareAcquisitionManifestError.invalidMesaCalibrationRecord(
        "mesa_calibration.der is neither a signed FSC2 IMG4 nor a signed FSCl comb record"
      )
    }

    private static func parseTLV(_ bytes: [UInt8], at start: Int) -> DERElement? {
      guard start >= 0, start + 2 <= bytes.count else { return nil }
      let tag = bytes[start]
      let lenByte = bytes[start + 1]
      let length: Int
      let headerLen: Int
      if lenByte < 0x80 {
        length = Int(lenByte)
        headerLen = 2
      } else {
        let count = Int(lenByte & 0x7F)
        guard (1...4).contains(count), start + 2 + count <= bytes.count else { return nil }
        guard bytes[start + 2] != 0 else { return nil }
        var acc = 0
        for i in 0..<count {
          acc = (acc << 8) | Int(bytes[start + 2 + i])
        }
        guard acc >= 0x80 else { return nil }
        length = acc
        headerLen = 2 + count
      }
      guard length <= bytes.count - (start + headerLen) else { return nil }
      return DERElement(
        tag: tag,
        contentStart: start + headerLen,
        end: start + headerLen + length
      )
    }

    private static func parseChildren(_ bytes: [UInt8], start: Int, end: Int) -> [DERElement]? {
      var cursor = start
      var result: [DERElement] = []
      while cursor < end {
        guard result.count < 1_024, let child = parseTLV(bytes, at: cursor), child.end <= end else {
          return nil
        }
        result.append(child)
        cursor = child.end
      }
      return result
    }

    private static func ia5Equals(_ bytes: [UInt8], _ el: DERElement, _ ascii: String) -> Bool {
      guard el.tag == 0x16 else { return false }
      let expected = Array(ascii.utf8)
      guard el.end - el.contentStart == expected.count else { return false }
      return bytes[el.contentStart..<el.end].elementsEqual(expected)
    }

    private static func containsSubsequence(
      _ bytes: [UInt8],
      range: Range<Int>,
      needle: [UInt8]
    ) -> Bool {
      guard !needle.isEmpty, range.count >= needle.count else { return false }
      let lastStart = range.upperBound - needle.count
      for idx in range.lowerBound...lastStart {
        if bytes[idx..<(idx + needle.count)].elementsEqual(needle) {
          return true
        }
      }
      return false
    }

    private static func isStandaloneFSC2IMG4(
      _ bytes: [UInt8],
      start: Int,
      outer: DERElement
    ) -> Bool {
      guard let parts = parseChildren(bytes, start: outer.contentStart, end: outer.end),
        parts.count >= 3,
        ia5Equals(bytes, parts[0], "IMG4"),
        parts[1].tag == 0x30,
        parts[2].tag == 0xA0,
        let im4p = parseChildren(bytes, start: parts[1].contentStart, end: parts[1].end),
        im4p.count == 4,
        ia5Equals(bytes, im4p[0], "IM4P"),
        ia5Equals(bytes, im4p[1], "FSC2"),
        im4p[2].tag == 0x16,
        im4p[2].end > im4p[2].contentStart,
        im4p[3].tag == 0x04,
        im4p[3].end > im4p[3].contentStart
      else {
        return false
      }
      let calbEnd = min(im4p[3].end, im4p[3].contentStart + 256)
      guard
        containsSubsequence(
          bytes, range: im4p[3].contentStart..<calbEnd, needle: Array("CALB".utf8)),
        containsSubsequence(
          bytes, range: parts[2].contentStart..<parts[2].end, needle: Array("IM4M".utf8))
      else {
        return false
      }
      return true
    }

    private static func isCompleteFSClComb(
      _ bytes: [UInt8],
      start: Int,
      outer: DERElement
    ) -> Bool {
      guard let fields = parseChildren(bytes, start: outer.contentStart, end: outer.end),
        fields.count == 3,
        ia5Equals(bytes, fields[0], "comb"),
        fields[1].tag == 0x30,
        fields[2].tag == 0x30,
        let fdrd = parseChildren(bytes, start: fields[1].contentStart, end: fields[1].end),
        let secb = parseChildren(bytes, start: fields[2].contentStart, end: fields[2].end),
        fdrd.count == 2,
        ia5Equals(bytes, fdrd[0], "fdrd"),
        fdrd[1].tag == 0x04,
        !secb.isEmpty,
        ia5Equals(bytes, secb[0], "secb"),
        let image = parseTLV(bytes, at: fdrd[1].contentStart),
        image.tag == 0x30,
        image.end == fdrd[1].end,
        let parts = parseChildren(bytes, start: image.contentStart, end: image.end),
        parts.count >= 2,
        ia5Equals(bytes, parts[0], "IMG4"),
        parts[1].tag == 0x30,
        let im4p = parseChildren(bytes, start: parts[1].contentStart, end: parts[1].end),
        im4p.count >= 4,
        ia5Equals(bytes, im4p[0], "IM4P"),
        ia5Equals(bytes, im4p[1], "FSCl"),
        im4p[2].tag == 0x16,
        im4p[3].tag == 0x04
      else {
        return false
      }
      let calbEnd = min(im4p[3].end, im4p[3].contentStart + 64)
      guard
        containsSubsequence(
          bytes, range: im4p[3].contentStart..<calbEnd, needle: Array("CALB".utf8)),
        containsSubsequence(bytes, range: parts[1].end..<image.end, needle: Array("IM4M".utf8)),
        containsSubsequence(bytes, range: parts[1].end..<image.end, needle: Array("FSCl".utf8))
      else {
        return false
      }
      return true
    }

    private static func findMarkerIndices(in bytes: [UInt8], marker: [UInt8]) -> [Int] {
      guard !marker.isEmpty, bytes.count >= marker.count else { return [] }
      var matches: [Int] = []
      let first = marker[0]
      let limit = bytes.count - marker.count
      var idx = 0
      while idx <= limit {
        if bytes[idx] == first && bytes[idx..<(idx + marker.count)].elementsEqual(marker) {
          matches.append(idx)
        }
        idx += 1
      }
      return matches
    }

    private static func findFSC2IMG4(in bytes: [UInt8]) -> Set<Data> {
      let marker: [UInt8] = [0x16, 0x04, 0x49, 0x4D, 0x47, 0x34]  // \x16\x04IMG4
      var found: Set<Data> = []
      for at in findMarkerIndices(in: bytes, marker: marker) {
        for header in 2...6 {
          let start = at - header
          guard start >= 0, bytes[start] == 0x30,
            let outer = parseTLV(bytes, at: start),
            outer.contentStart == at,
            outer.end - start <= maxCalibrationBytes
          else {
            continue
          }
          if isStandaloneFSC2IMG4(bytes, start: start, outer: outer) {
            found.insert(Data(bytes[start..<outer.end]))
          }
        }
      }
      return found
    }

    private static func findFSClComb(in bytes: [UInt8]) -> Set<Data> {
      let marker: [UInt8] = [0x16, 0x04, 0x63, 0x6F, 0x6D, 0x62]  // \x16\x04comb
      var found: Set<Data> = []
      for at in findMarkerIndices(in: bytes, marker: marker) {
        for header in 2...6 {
          let start = at - header
          guard start >= 0, bytes[start] == 0x30,
            let outer = parseTLV(bytes, at: start),
            outer.contentStart == at,
            outer.end - start <= maxCalibrationBytes
          else {
            continue
          }
          if isCompleteFSClComb(bytes, start: start, outer: outer) {
            found.insert(Data(bytes[start..<outer.end]))
          }
        }
      }
      return found
    }
  }

  // MARK: - Strict JSON Duplicate, Unknown Key, and Explicit Null Validator

  enum StrictJSONKeyValidator {
    static func rejectUnknownKeys(
      from decoder: any Decoder,
      allowed: Set<String>,
      context: String
    ) throws {
      let container = try decoder.container(keyedBy: AnyCodingKey.self)
      for key in container.allKeys.sorted(by: { $0.stringValue < $1.stringValue })
      where !allowed.contains(key.stringValue) {
        throw FirmwareAcquisitionManifestError.invalidManifestJSON(
          "unknown key \(context).\(key.stringValue)"
        )
      }
    }

    /// Decodes an optional typed property while rejecting explicit JSON `null`
    /// consistently across Swift and Python (absent key -> `nil`; explicit `null` -> error).
    static func decodeOptionalNoNull<T: Decodable, Key: CodingKey>(
      _ type: T.Type,
      from container: KeyedDecodingContainer<Key>,
      forKey key: Key,
      context: String
    ) throws -> T? {
      guard container.contains(key) else {
        return nil
      }
      if try container.decodeNil(forKey: key) {
        throw FirmwareAcquisitionManifestError.invalidManifestJSON(
          "explicit null is forbidden for \(context).\(key.stringValue)"
        )
      }
      return try container.decode(type, forKey: key)
    }

    /// Recursively scans raw UTF-8 JSON bytes and rejects duplicate object keys
    /// at every nesting depth before `JSONDecoder` decodes the payload.
    static func rejectDuplicateKeys(in data: Data) throws {
      var scanner = JSONDuplicateKeyScanner(bytes: Array(data))
      try scanner.scanDocument()
    }
  }

  private struct JSONDuplicateKeyScanner {
    let bytes: [UInt8]
    var index: Int = 0
    var depth: Int = 0
    static let maxDepth = 64

    mutating func scanDocument() throws {
      skipWhitespace()
      try scanValue()
      skipWhitespace()
      if index != bytes.count {
        throw FirmwareAcquisitionManifestError.invalidManifestJSON("trailing garbage in JSON")
      }
    }

    private mutating func skipWhitespace() {
      while index < bytes.count {
        switch bytes[index] {
        case 0x20, 0x09, 0x0A, 0x0D:
          index += 1
        default:
          return
        }
      }
    }

    private mutating func scanValue() throws {
      skipWhitespace()
      guard index < bytes.count else {
        throw FirmwareAcquisitionManifestError.invalidManifestJSON("unexpected end of JSON")
      }
      switch bytes[index] {
      case 0x7B:  // '{'
        try scanObject()
      case 0x5B:  // '['
        try scanArray()
      case 0x22:  // '"'
        _ = try scanString()
      case 0x74:  // true
        try expectLiteral("true")
      case 0x66:  // false
        try expectLiteral("false")
      case 0x6E:  // null
        try expectLiteral("null")
      case 0x2D, 0x30...0x39:
        try scanNumber()
      default:
        throw FirmwareAcquisitionManifestError.invalidManifestJSON("unexpected JSON token")
      }
    }

    private mutating func scanObject() throws {
      depth += 1
      guard depth <= Self.maxDepth else {
        throw FirmwareAcquisitionManifestError.invalidManifestJSON("JSON nesting too deep")
      }
      defer { depth -= 1 }

      index += 1  // '{'
      skipWhitespace()
      var seenKeys: Set<String> = []
      if index < bytes.count && bytes[index] == 0x7D {
        index += 1
        return
      }
      while true {
        skipWhitespace()
        guard index < bytes.count && bytes[index] == 0x22 else {
          throw FirmwareAcquisitionManifestError.invalidManifestJSON("expected object key string")
        }
        let key = try scanString()
        if !seenKeys.insert(key).inserted {
          throw FirmwareAcquisitionManifestError.duplicateJSONKey(key)
        }
        skipWhitespace()
        guard index < bytes.count && bytes[index] == 0x3A else {
          throw FirmwareAcquisitionManifestError.invalidManifestJSON("expected ':' after key")
        }
        index += 1
        try scanValue()
        skipWhitespace()
        guard index < bytes.count else {
          throw FirmwareAcquisitionManifestError.invalidManifestJSON("unterminated JSON object")
        }
        if bytes[index] == 0x2C {  // ','
          index += 1
          continue
        }
        if bytes[index] == 0x7D {  // '}'
          index += 1
          return
        }
        throw FirmwareAcquisitionManifestError.invalidManifestJSON("expected ',' or '}' in object")
      }
    }

    private mutating func scanArray() throws {
      depth += 1
      guard depth <= Self.maxDepth else {
        throw FirmwareAcquisitionManifestError.invalidManifestJSON("JSON nesting too deep")
      }
      defer { depth -= 1 }

      index += 1  // '['
      skipWhitespace()
      if index < bytes.count && bytes[index] == 0x5D {
        index += 1
        return
      }
      while true {
        try scanValue()
        skipWhitespace()
        guard index < bytes.count else {
          throw FirmwareAcquisitionManifestError.invalidManifestJSON("unterminated JSON array")
        }
        if bytes[index] == 0x2C {
          index += 1
          continue
        }
        if bytes[index] == 0x5D {
          index += 1
          return
        }
        throw FirmwareAcquisitionManifestError.invalidManifestJSON("expected ',' or ']' in array")
      }
    }

    private mutating func scanString() throws -> String {
      let start = index
      index += 1  // '"'
      while index < bytes.count {
        let byte = bytes[index]
        if byte == 0x22 {  // '"'
          index += 1
          let slice = Data(bytes[start..<index])
          guard let decoded = try? JSONDecoder().decode(String.self, from: slice) else {
            throw FirmwareAcquisitionManifestError.invalidManifestJSON("invalid JSON string")
          }
          return decoded
        }
        if byte == 0x5C {  // '\'
          index += 1
          guard index < bytes.count else {
            throw FirmwareAcquisitionManifestError.invalidManifestJSON("unterminated escape")
          }
          if bytes[index] == 0x75 {  // \uXXXX
            guard index + 4 < bytes.count else {
              throw FirmwareAcquisitionManifestError.invalidManifestJSON("truncated unicode escape")
            }
            index += 5
          } else {
            index += 1
          }
          continue
        }
        if byte < 0x20 {
          throw FirmwareAcquisitionManifestError.invalidManifestJSON("control character in string")
        }
        index += 1
      }
      throw FirmwareAcquisitionManifestError.invalidManifestJSON("unterminated JSON string")
    }

    private mutating func expectLiteral(_ literal: String) throws {
      let expected = Array(literal.utf8)
      guard index + expected.count <= bytes.count,
        Array(bytes[index..<(index + expected.count)]) == expected
      else {
        throw FirmwareAcquisitionManifestError.invalidManifestJSON("invalid JSON literal")
      }
      index += expected.count
    }

    private mutating func scanNumber() throws {
      if bytes[index] == 0x2D { index += 1 }
      guard index < bytes.count else {
        throw FirmwareAcquisitionManifestError.invalidManifestJSON("invalid JSON number")
      }
      if bytes[index] == 0x30 {
        index += 1
      } else if (0x31...0x39).contains(bytes[index]) {
        while index < bytes.count && (0x30...0x39).contains(bytes[index]) {
          index += 1
        }
      } else {
        throw FirmwareAcquisitionManifestError.invalidManifestJSON("invalid JSON number")
      }
      if index < bytes.count && bytes[index] == 0x2E {
        index += 1
        guard index < bytes.count && (0x30...0x39).contains(bytes[index]) else {
          throw FirmwareAcquisitionManifestError.invalidManifestJSON("invalid JSON fraction")
        }
        while index < bytes.count && (0x30...0x39).contains(bytes[index]) {
          index += 1
        }
      }
      if index < bytes.count && (bytes[index] == 0x65 || bytes[index] == 0x45) {
        index += 1
        if index < bytes.count && (bytes[index] == 0x2B || bytes[index] == 0x2D) {
          index += 1
        }
        guard index < bytes.count && (0x30...0x39).contains(bytes[index]) else {
          throw FirmwareAcquisitionManifestError.invalidManifestJSON("invalid JSON exponent")
        }
        while index < bytes.count && (0x30...0x39).contains(bytes[index]) {
          index += 1
        }
      }
    }
  }

  // MARK: - Shared Descriptor-Relative POSIX Helpers

  enum FirmwareBundlePOSIX {
    struct FileIdentity: Hashable {
      let dev: dev_t
      let ino: ino_t
    }

    static let allowedSystemSymlinks: [String: String] = [
      "/var": "private/var",
      "/tmp": "private/tmp",
      "/etc": "private/etc",
    ]

    static func validateNoSymlinkAncestors(
      for url: URL,
      leafMustExist: Bool
    ) throws -> URL {
      guard url.isFileURL else {
        throw FirmwareAcquisitionManifestError.invalidBundlePath(url.absoluteString)
      }
      let rawPath = url.path
      guard rawPath.hasPrefix("/"),
        !rawPath.contains("\0"),
        !rawPath.contains("\\"),
        rawPath.utf8.allSatisfy({ $0 >= 0x20 && $0 != 0x7F })
      else {
        throw FirmwareAcquisitionManifestError.invalidBundlePath(rawPath)
      }
      let rawComponents = rawPath.split(separator: "/", omittingEmptySubsequences: false).map(
        String.init
      )
      guard !rawComponents.contains("..") else {
        throw FirmwareAcquisitionManifestError.invalidBundlePath(rawPath)
      }

      let cleanComponents = rawComponents.filter { !$0.isEmpty && $0 != "." }
      var currentPath = ""
      for (idx, comp) in cleanComponents.enumerated() {
        currentPath += "/" + comp
        let isLeaf = idx == cleanComponents.count - 1
        var st = stat()
        if lstat(currentPath, &st) != 0 {
          if isLeaf && !leafMustExist && errno == ENOENT {
            break
          }
          throw FirmwareAcquisitionManifestError.ioError(path: currentPath, errno: errno)
        }
        if (st.st_mode & S_IFMT) == S_IFLNK {
          if isLeaf {
            throw FirmwareAcquisitionManifestError.symlinkEncountered(currentPath)
          }
          guard let allowedTarget = allowedSystemSymlinks[currentPath],
            let actualTarget = readlinkString(at: currentPath),
            actualTarget == allowedTarget
          else {
            throw FirmwareAcquisitionManifestError.symlinkEncountered(currentPath)
          }
        }
      }

      if leafMustExist {
        guard let resolved = realpathString(at: rawPath) else {
          throw FirmwareAcquisitionManifestError.ioError(path: rawPath, errno: errno)
        }
        return URL(fileURLWithPath: resolved, isDirectory: true)
      }
      return URL(fileURLWithPath: rawPath, isDirectory: true).standardizedFileURL
    }

    static func openValidatedPrivateDirectory(
      at url: URL,
      expectedOwner: uid_t
    ) throws -> Int32 {
      let fd = open(url.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      guard fd >= 0 else {
        if errno == ELOOP {
          throw FirmwareAcquisitionManifestError.symlinkEncountered(url.path)
        }
        throw FirmwareAcquisitionManifestError.ioError(path: url.path, errno: errno)
      }
      var st = stat()
      guard fstat(fd, &st) == 0 else {
        let err = errno
        Darwin.close(fd)
        throw FirmwareAcquisitionManifestError.ioError(path: url.path, errno: err)
      }
      guard (st.st_mode & S_IFMT) == S_IFDIR else {
        Darwin.close(fd)
        throw FirmwareAcquisitionManifestError.nonRegularFile(url.path)
      }
      guard st.st_uid == expectedOwner else {
        Darwin.close(fd)
        throw FirmwareAcquisitionManifestError.unexpectedOwner(
          path: url.path,
          expected: expectedOwner,
          actual: st.st_uid
        )
      }
      let mode = UInt16(st.st_mode & 0o7777)
      guard mode == 0o700 else {
        Darwin.close(fd)
        throw FirmwareAcquisitionManifestError.unsafeDirectoryPermissions(
          path: url.path,
          mode: mode
        )
      }
      return fd
    }

    static func validateRegularFileStat(
      _ st: stat,
      relativePath: String,
      expectedOwner: uid_t,
      expectedDevice: dev_t
    ) throws {
      let kind = st.st_mode & S_IFMT
      if kind == S_IFLNK {
        throw FirmwareAcquisitionManifestError.symlinkEncountered(relativePath)
      }
      guard kind == S_IFREG else {
        throw FirmwareAcquisitionManifestError.nonRegularFile(relativePath)
      }
      guard st.st_nlink == 1 else {
        throw FirmwareAcquisitionManifestError.hardlinkedFile(
          path: relativePath,
          linkCount: UInt64(st.st_nlink)
        )
      }
      guard st.st_uid == expectedOwner else {
        throw FirmwareAcquisitionManifestError.unexpectedOwner(
          path: relativePath,
          expected: expectedOwner,
          actual: st.st_uid
        )
      }
      guard st.st_dev == expectedDevice else {
        throw FirmwareAcquisitionManifestError.crossDeviceBoundary(relativePath)
      }
      let mode = UInt16(st.st_mode & 0o7777)
      guard mode == 0o600 else {
        throw FirmwareAcquisitionManifestError.unsafeFilePermissions(
          path: relativePath,
          mode: mode
        )
      }
    }

    static func readBoundedFileAndHash(
      fd: Int32,
      relativePath: String,
      maxBytes: UInt64
    ) throws -> (Data, String) {
      var data = Data()
      var hasher = SHA256()
      var buffer = [UInt8](repeating: 0, count: 65_536)
      var total: UInt64 = 0
      while true {
        let n = Darwin.read(fd, &buffer, buffer.count)
        if n == 0 {
          break
        }
        if n < 0 {
          if errno == EINTR { continue }
          throw FirmwareAcquisitionManifestError.ioError(path: relativePath, errno: errno)
        }
        total += UInt64(n)
        if total > maxBytes {
          throw FirmwareAcquisitionManifestError.manifestTooLarge(total)
        }
        data.append(contentsOf: buffer[0..<n])
        hasher.update(data: buffer[0..<n])
      }
      let digest = hasher.finalize().map { String(format: "%02x", $0) }.joined()
      return (data, digest)
    }

    static func streamHashBoundedFile(
      fd: Int32,
      relativePath: String,
      maxBytes: UInt64
    ) throws -> (UInt64, String) {
      var hasher = SHA256()
      var buffer = [UInt8](repeating: 0, count: 262_144)
      var total: UInt64 = 0
      while true {
        let n = Darwin.read(fd, &buffer, buffer.count)
        if n == 0 {
          break
        }
        if n < 0 {
          if errno == EINTR { continue }
          throw FirmwareAcquisitionManifestError.ioError(path: relativePath, errno: errno)
        }
        total += UInt64(n)
        if total > maxBytes {
          throw FirmwareAcquisitionManifestError.sizeMismatch(
            path: relativePath,
            expected: maxBytes,
            actual: total
          )
        }
        hasher.update(data: buffer[0..<n])
      }
      let digest = hasher.finalize().map { String(format: "%02x", $0) }.joined()
      return (total, digest)
    }

    static func readlinkString(at path: String) -> String? {
      var buffer = [CChar](repeating: 0, count: Int(PATH_MAX) + 1)
      let length = Darwin.readlink(path, &buffer, Int(PATH_MAX))
      guard length > 0 else { return nil }
      buffer[length] = 0
      let bytes = buffer[0..<length].map { UInt8(bitPattern: $0) }
      return String(decoding: bytes, as: UTF8.self)
    }

    static func realpathString(at path: String) -> String? {
      var buffer = [CChar](repeating: 0, count: Int(PATH_MAX))
      guard Darwin.realpath(path, &buffer) != nil else { return nil }
      let length = buffer.firstIndex(of: 0) ?? buffer.count
      let utf8Bytes = buffer[0..<length].map { UInt8(bitPattern: $0) }
      return String(decoding: utf8Bytes, as: UTF8.self)
    }

    private static func existingIdentity(at path: String) -> FileIdentity? {
      var st = stat()
      guard lstat(path, &st) == 0 else { return nil }
      return FileIdentity(dev: st.st_dev, ino: st.st_ino)
    }

    private static func ancestorIdentities(for url: URL) -> Set<FileIdentity> {
      var result: Set<FileIdentity> = []
      var cur = url.standardizedFileURL
      for _ in 0..<512 {
        if let id = existingIdentity(at: cur.path) {
          result.insert(id)
        }
        let parent = cur.deletingLastPathComponent()
        if parent.path == cur.path { break }
        cur = parent
      }
      return result
    }

    /// Detects path equality or containment across exact, case-folded / Unicode
    /// normalized, and `(st_dev, st_ino)` ancestor aliases (APFS safe, matching
    /// `omarchy_stub_worker.py:1472-1490`).
    static func pathsOverlap(_ lhs: URL, _ rhs: URL) -> Bool {
      let aPath = realpathString(at: lhs.path) ?? lhs.standardizedFileURL.path
      let bPath = realpathString(at: rhs.path) ?? rhs.standardizedFileURL.path

      func trimmed(_ p: String) -> String {
        p.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
      }
      let aExact = trimmed(aPath)
      let bExact = trimmed(bPath)
      if aExact == bExact || aExact.isEmpty || bExact.isEmpty { return true }
      if aExact.hasPrefix(bExact + "/") || bExact.hasPrefix(aExact + "/") { return true }

      // APFS case-insensitive & Unicode-normalized containment check.
      let aNorm = aExact.lowercased().decomposedStringWithCanonicalMapping
      let bNorm = bExact.lowercased().decomposedStringWithCanonicalMapping
      if aNorm == bNorm || aNorm.hasPrefix(bNorm + "/") || bNorm.hasPrefix(aNorm + "/") {
        return true
      }

      // Physical (st_dev, st_ino) ancestor containment check.
      let aURL = URL(fileURLWithPath: aPath)
      let bURL = URL(fileURLWithPath: bPath)
      if let idA = existingIdentity(at: aPath), ancestorIdentities(for: bURL).contains(idA) {
        return true
      }
      if let idB = existingIdentity(at: bPath), ancestorIdentities(for: aURL).contains(idB) {
        return true
      }
      let parentA = existingIdentity(at: aURL.deletingLastPathComponent().path)
      let parentB = existingIdentity(at: bURL.deletingLastPathComponent().path)
      if let parentA, parentA == parentB {
        let leafA = aURL.lastPathComponent.lowercased().decomposedStringWithCanonicalMapping
        let leafB = bURL.lastPathComponent.lowercased().decomposedStringWithCanonicalMapping
        if leafA == leafB {
          return true
        }
      }
      return false
    }

    static func removeTreeDescriptorRelative(parentFD: Int32, name: String) {
      _ = removeTreeDescriptorRelativeCollectingErrors(parentFD: parentFD, name: name)
    }

    static func removeTreeDescriptorRelativeCollectingErrors(
      parentFD: Int32,
      name: String
    ) -> [String] {
      var st = stat()
      if fstatat(parentFD, name, &st, AT_SYMLINK_NOFOLLOW) != 0 {
        if errno == ENOENT { return [] }
        return ["fstatat(\(name)): errno=\(errno)"]
      }
      if (st.st_mode & S_IFMT) != S_IFDIR {
        if unlinkat(parentFD, name, 0) != 0 && errno != ENOENT {
          return ["unlinkat(\(name)): errno=\(errno)"]
        }
        return []
      }
      let dirFD = openat(parentFD, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      guard dirFD >= 0 else {
        if errno == ENOENT { return [] }
        return ["openat(\(name)): errno=\(errno)"]
      }
      var errors: [String] = []
      let dupFD = dup(dirFD)
      if dupFD >= 0, let stream = fdopendir(dupFD) {
        var children: [String] = []
        while true {
          errno = 0
          guard let ent = readdir(stream) else {
            if errno != 0 {
              errors.append("readdir(\(name)): errno=\(errno)")
            }
            break
          }
          let child = withUnsafePointer(to: ent.pointee.d_name) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXNAMLEN) + 1) {
              String(cString: $0)
            }
          }
          if child != "." && child != ".." {
            children.append(child)
          }
        }
        closedir(stream)
        for child in children {
          errors.append(
            contentsOf: removeTreeDescriptorRelativeCollectingErrors(
              parentFD: dirFD,
              name: child
            )
          )
        }
      } else {
        let err = errno
        if dupFD >= 0 { Darwin.close(dupFD) }
        errors.append("fdopendir(\(name)): errno=\(err)")
      }
      Darwin.close(dirFD)
      if unlinkat(parentFD, name, AT_REMOVEDIR) != 0 && errno != ENOENT {
        errors.append("rmdir(\(name)): errno=\(errno)")
      }
      return errors
    }
  }
#endif
