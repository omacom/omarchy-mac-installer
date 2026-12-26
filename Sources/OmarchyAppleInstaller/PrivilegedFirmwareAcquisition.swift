#if os(macOS)
  import CryptoKit
  import Darwin
  import Foundation

  /// Kinds of live IORegistry snapshots captured by `PrivilegedFirmwareAcquisition`.
  public enum IORegSnapshotKind: String, CaseIterable, Codable, Equatable, Hashable, Sendable {
    /// `ioreg -a -r -p IODeviceTree -n chosen -d 1` (Neo BT MAC address).
    case chosen = "chosen"
    /// `ioreg -r -a -n exbright -l` (Neo J700 CT817 ALS calibration).
    case exbrightLSCI = "exbright_lsci"
    /// `ioreg -r -a -n als -l` (non-Neo ALS calibration).
    case als = "als"
    /// `ioreg -a -r -p IODeviceTree -n wlan -d 1` (Broadcom WLAN board/PCI vendor).
    case wlan = "wlan"
    /// `ioreg -a -r -p IODeviceTree -n arm-io -d 2` (Neo built-in `spi2` sensor check).
    case armIOSPI2 = "arm_io_spi2"

    var bundleFileName: String {
      "\(rawValue).plist"
    }
  }

  /// Metadata describing one entry in Apple's factory-data cache before the
  /// acquisition collector decides whether to read or ignore it.
  public struct LiveFactoryEntryDescriptor: Equatable, Hashable, Sendable {
    public let name: String
    public let isRegularFile: Bool
    public let isSymlink: Bool
    public let sizeBytes: UInt64

    public init(
      name: String,
      isRegularFile: Bool = true,
      isSymlink: Bool = false,
      sizeBytes: UInt64
    ) {
      self.name = name
      self.isRegularFile = isRegularFile
      self.isSymlink = isSymlink
      self.sizeBytes = sizeBytes
    }
  }

  /// One bounded file payload supplied by a live host input reader.
  public struct LiveCapturedFileSource: Equatable, Sendable {
    public let relativePath: String
    public let data: Data
    public let isSymlink: Bool
    public let isRegularFile: Bool

    public init(
      relativePath: String,
      data: Data,
      isSymlink: Bool = false,
      isRegularFile: Bool = true
    ) {
      self.relativePath = relativePath
      self.data = data
      self.isSymlink = isSymlink
      self.isRegularFile = isRegularFile
    }
  }

  /// Bounded live Recovery ramdisk inputs returned by `LiveFirmwareInputReading`.
  public struct LiveRecoveryInputTree: Equatable, Sendable {
    public let wifiFiles: [LiveCapturedFileSource]
    public let wifiAliases: [String: String]
    public let bluetoothFiles: [LiveCapturedFileSource]
    /// Camera daemons from `usr/sbin` or `usr/libexec` (supporting both
    /// `appleh13camerad` and `appleh16camerad` decoupled from `j700ap`).
    public let cameraDaemons: [LiveCapturedFileSource]
    public let multitouchFiles: [LiveCapturedFileSource]
    public let kernelFiles: [LiveCapturedFileSource]
    public let alsFiles: [LiveCapturedFileSource]
    public let asmediaFiles: [LiveCapturedFileSource]

    public init(
      wifiFiles: [LiveCapturedFileSource] = [],
      wifiAliases: [String: String] = [:],
      bluetoothFiles: [LiveCapturedFileSource] = [],
      cameraDaemons: [LiveCapturedFileSource] = [],
      multitouchFiles: [LiveCapturedFileSource] = [],
      kernelFiles: [LiveCapturedFileSource] = [],
      alsFiles: [LiveCapturedFileSource] = [],
      asmediaFiles: [LiveCapturedFileSource] = []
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
  }

  /// Bounded IPSW FUD/IM4P/kernelcache and pinned Apple 25G83 Neo radio inputs.
  public struct LiveIPSWInputTree: Equatable, Sendable {
    public let fudFirmwareFiles: [LiveCapturedFileSource]
    public let kernelcache: LiveCapturedFileSource?
    public let pinnedRadio25G83Files: [LiveCapturedFileSource]
    public let audioTuningFiles: [LiveCapturedFileSource]
    public let displayCalibrationFiles: [LiveCapturedFileSource]
    public let displayVendorCalibration: LiveCapturedFileSource?
    public let ispANEFile: LiveCapturedFileSource?
    public let centauriFiles: [LiveCapturedFileSource]
    public let touchscreenFirmware: LiveCapturedFileSource?

    public init(
      fudFirmwareFiles: [LiveCapturedFileSource] = [],
      kernelcache: LiveCapturedFileSource? = nil,
      pinnedRadio25G83Files: [LiveCapturedFileSource] = [],
      audioTuningFiles: [LiveCapturedFileSource] = [],
      displayCalibrationFiles: [LiveCapturedFileSource] = [],
      displayVendorCalibration: LiveCapturedFileSource? = nil,
      ispANEFile: LiveCapturedFileSource? = nil,
      centauriFiles: [LiveCapturedFileSource] = [],
      touchscreenFirmware: LiveCapturedFileSource? = nil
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
  }

  /// Bounded installed-system Wi-Fi fallback tree from `/usr/share/firmware/wifi`.
  public struct LiveInstalledSystemWiFiTree: Equatable, Sendable {
    public let sourceVolumeReadOnly: Bool
    public let files: [LiveCapturedFileSource]
    public let wifiAliases: [String: String]

    public init(
      sourceVolumeReadOnly: Bool,
      files: [LiveCapturedFileSource] = [],
      wifiAliases: [String: String] = [:]
    ) {
      self.sourceVolumeReadOnly = sourceVolumeReadOnly
      self.files = files
      self.wifiAliases = wifiAliases
    }
  }

  /// Injectable host reader isolating `PrivilegedFirmwareAcquisition` from live
  /// `/dev/disk*`, `ioreg`, `/System/Volumes/Hardware/FactoryData`, mounted
  /// Recovery ramdisks, and `/usr/share/firmware/wifi`.
  public protocol LiveFirmwareInputReading: Sendable {
    /// Reads the bounded `Apple_APFS_ISC` partition image into helper memory
    /// ONLY so `PrivilegedFirmwareAcquisition` can carve out the single signed
    /// `FSCl`/`FSC2` calibration record. The raw partition bytes are NEVER
    /// staged onto disk or passed across the offline parser seam.
    func readISCPartitionImage(maxBytes: UInt64) throws -> Data?
    func listFactoryDataEntries() throws -> [LiveFactoryEntryDescriptor]
    func readFactoryDataEntry(named name: String, maxBytes: UInt64) throws -> Data
    func readIORegSnapshot(_ kind: IORegSnapshotKind, maxBytes: UInt64) throws -> Data?
    func readRecoveryInputs(maxBytes: UInt64) throws -> LiveRecoveryInputTree
    func readIPSWInputs(maxBytes: UInt64) throws -> LiveIPSWInputTree
    func readInstalledSystemWiFi(maxBytes: UInt64) throws -> LiveInstalledSystemWiFiTree?
  }

  /// Configuration for a privileged firmware acquisition pass.
  public struct FirmwareAcquisitionRequest: Equatable, Sendable {
    public let host: FirmwareHostMetadata
    public let collectISCPartition: Bool
    public let collectMesaFactoryRecords: Bool
    public let collectBWC2Record: Bool
    public let collectHmCARecords: Bool
    public let collectWave2FactoryRecords: Bool
    public let requestedIORegSnapshots: [IORegSnapshotKind]
    public let collectInstalledSystemWiFi: Bool
    /// Optional explicit allowlisted factory record names requested by a caller.
    /// Every entry is validated strictly against the allowlist and forbidden-key
    /// denylist (`MSRk-*`, `root_key`, `sep`, `private_key` are rejected) and
    /// must be present in the live factory cache when requested.
    public let explicitFactoryRecordNames: [String]

    public init(
      host: FirmwareHostMetadata,
      collectISCPartition: Bool = false,
      collectMesaFactoryRecords: Bool = false,
      collectBWC2Record: Bool = false,
      collectHmCARecords: Bool = true,
      collectWave2FactoryRecords: Bool = false,
      requestedIORegSnapshots: [IORegSnapshotKind] = IORegSnapshotKind.allCases,
      collectInstalledSystemWiFi: Bool = true,
      explicitFactoryRecordNames: [String] = []
    ) {
      self.host = host
      self.collectISCPartition = collectISCPartition
      self.collectMesaFactoryRecords = collectMesaFactoryRecords
      self.collectBWC2Record = collectBWC2Record
      self.collectHmCARecords = collectHmCARecords
      self.collectWave2FactoryRecords = collectWave2FactoryRecords
      self.requestedIORegSnapshots = requestedIORegSnapshots
      self.collectInstalledSystemWiFi = collectInstalledSystemWiFi
      self.explicitFactoryRecordNames = explicitFactoryRecordNames
    }

    /// Standard request preset matching the host's `deviceClass` (e.g. `j700ap`
    /// inspects `arm-io`/`spi2` FIRST and only carves ISC/Mesa when built-in
    /// SPI2 is present, while M1–M5 capture wlan/als/HmCA and installed-system
    /// Wi-Fi).
    public static func standard(for host: FirmwareHostMetadata) -> FirmwareAcquisitionRequest {
      if host.deviceClass == "j700ap" {
        return FirmwareAcquisitionRequest(
          host: host,
          collectISCPartition: true,
          collectMesaFactoryRecords: true,
          collectBWC2Record: true,
          collectHmCARecords: false,
          collectWave2FactoryRecords: true,
          requestedIORegSnapshots: [.armIOSPI2, .chosen, .exbrightLSCI],
          collectInstalledSystemWiFi: false
        )
      }
      return FirmwareAcquisitionRequest(
        host: host,
        collectISCPartition: false,
        collectMesaFactoryRecords: false,
        collectBWC2Record: false,
        collectHmCARecords: true,
        collectWave2FactoryRecords: true,
        requestedIORegSnapshots: [.als, .wlan],
        collectInstalledSystemWiFi: true
      )
    }
  }

  /// Errors raised by `PrivilegedFirmwareAcquisition`.
  public enum PrivilegedFirmwareAcquisitionError: Error, Equatable, Sendable {
    case invalidStagingParent(String)
    case invalidHostMetadata(String)
    case forbiddenKeyRequested(String)
    case disallowedFactoryRecord(String)
    case missingExplicitFactoryRecord(String)
    case symlinkInputRejected(String)
    case nonRegularInputRejected(String)
    case unsafeRelativePath(String)
    case disallowedSourceFile(section: String, path: String)
    case unpinned25G83RadioFile(path: String, detail: String)
    case invalidMesaCalibration(String)
    case ambiguousFactoryRecord(kind: String, count: Int)
    case trustObjectValidationFailed(String)
    case nonReadOnlySystemWiFiVolume
    case emptyInput(String)
    case byteLimitExceeded(category: FirmwareCaptureCategory, bytes: UInt64, limit: UInt64)
    case totalByteLimitExceeded(bytes: UInt64, limit: UInt64)
    case fileCountExceeded(count: Int, limit: Int)
    case duplicatePath(String)
    case stagingWriteFailed(path: String, errno: Int32)
    case postWriteValidationFailed(FirmwareAcquisitionManifestError)
  }

  /// Helper-side bounded collector that gathers ONLY allowlisted live host
  /// inputs into a fresh private `0700` staging bundle (`0600` regular files +
  /// `acquisition-manifest.json`), rejecting symlinks, path traversals,
  /// unpinned 25G83 radio inputs, raw ISC whole-partition dumps, and
  /// device-private root keys (`MSRk-*`, `root_key`, `sep`, `private_key`).
  public struct PrivilegedFirmwareAcquisition: Sendable {
    private let expectedOwner: uid_t
    private let limits: FirmwareCaptureLimits
    private let pinned25G83RadioPins: [String: PinnedRadio25G83Pin]

    public init(
      expectedOwner: uid_t = geteuid(),
      limits: FirmwareCaptureLimits = .default,
      pinned25G83RadioPins: [String: PinnedRadio25G83Pin] =
        FirmwareAcquisitionManifest.authoritative25G83RadioPins
    ) {
      self.expectedOwner = expectedOwner
      self.limits = limits
      self.pinned25G83RadioPins = pinned25G83RadioPins
    }

    /// Returns true if `name` is strictly allowlisted for factory-data capture
    /// (`seal-*` excluding `-current`, `trustobject-<64hex>`,
    /// `trustobject-current`, `BWC2-*`, or `HmCA*`).
    public static func isAllowlistedFactoryRecordName(_ name: String) -> Bool {
      guard !name.contains("/"),
        !name.contains("\\"),
        !name.contains(".."),
        !FirmwareAcquisitionManifest.isForbiddenKeyPath(name)
      else {
        return false
      }
      if FirmwareAcquisitionManifest.isAllowlistedSealName(name) { return true }
      if FirmwareAcquisitionManifest.allowlistedTrustObjectDigest(name) != nil { return true }
      if name == "trustobject-current" { return true }
      if FirmwareAcquisitionManifest.isAllowlistedBWC2Name(name) { return true }
      if FirmwareAcquisitionManifest.isAllowlistedHmCAName(name) { return true }
      if FirmwareAcquisitionManifest.isAllowlistedWave2FactoryName(name, prefix: "BWCl-") {
        return true
      }
      if FirmwareAcquisitionManifest.isAllowlistedWave2FactoryName(name, prefix: "ADCL-") {
        return true
      }
      if FirmwareAcquisitionManifest.isAllowlistedWave2FactoryName(name, prefix: "dCfg-") {
        return true
      }
      if FirmwareAcquisitionManifest.isAllowlistedWave2FactoryName(name, prefix: "GpCD-") {
        return true
      }
      return false
    }

    /// Parses an `arm-io` IORegistry plist to determine whether built-in `spi2`
    /// Touch ID hardware is present (matching `omarchy_mesa.has_builtin_sensor`).
    static func parseHasBuiltinSPI2(from plistData: Data) -> Bool? {
      guard
        let roots = try? PropertyListSerialization.propertyList(from: plistData, format: nil)
          as? [[String: Any]],
        roots.count == 1,
        let root = roots.first,
        (root["IORegistryEntryName"] as? String)?.split(separator: "@").first == "arm-io",
        let children = root["IORegistryEntryChildren"] as? [[String: Any]],
        !children.isEmpty
      else {
        return nil
      }
      return children.contains { child in
        (child["IORegistryEntryName"] as? String)?.split(separator: "@").first == "spi2"
      }
    }

    /// Acquires all allowlisted host inputs from `reader` into a newly created
    /// `0700` bundle directory inside `stagingParentDirectory`, writes every
    /// regular file atomically (`0600` + `fsync`), fsyncs every newly created
    /// intermediate directory, writes `acquisition-manifest.json` atomically
    /// (`0600` + `fsync`), validates the bundle end-to-end, and deletes the
    /// staging directory on any error.
    public func acquire(
      request: FirmwareAcquisitionRequest,
      reader: any LiveFirmwareInputReading,
      stagingParentDirectory: URL
    ) throws -> AcquiredFirmwareBundle {
      do {
        try FirmwareAcquisitionManifest.validateHostMetadata(request.host)
      } catch let error as FirmwareAcquisitionManifestError {
        throw PrivilegedFirmwareAcquisitionError.invalidHostMetadata(String(describing: error))
      }

      // Reject any caller-supplied explicit factory record outside the allowlist
      // (especially MSRk-*, root_key, sep, private_key).
      var explicitFactoryNames: Set<String> = []
      for explicitName in request.explicitFactoryRecordNames {
        if FirmwareAcquisitionManifest.isForbiddenKeyPath(explicitName) {
          throw PrivilegedFirmwareAcquisitionError.forbiddenKeyRequested(explicitName)
        }
        guard Self.isAllowlistedFactoryRecordName(explicitName) else {
          throw PrivilegedFirmwareAcquisitionError.disallowedFactoryRecord(explicitName)
        }
        explicitFactoryNames.insert(explicitName)
      }

      let canonicalParent: URL
      do {
        canonicalParent = try FirmwareBundlePOSIX.validateNoSymlinkAncestors(
          for: stagingParentDirectory,
          leafMustExist: true
        )
      } catch {
        throw PrivilegedFirmwareAcquisitionError.invalidStagingParent(stagingParentDirectory.path)
      }

      let parentFD = open(
        canonicalParent.path,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard parentFD >= 0 else {
        throw PrivilegedFirmwareAcquisitionError.invalidStagingParent(canonicalParent.path)
      }
      defer { Darwin.close(parentFD) }

      var parentStat = stat()
      guard fstat(parentFD, &parentStat) == 0,
        (parentStat.st_mode & S_IFMT) == S_IFDIR,
        parentStat.st_uid == expectedOwner
      else {
        throw PrivilegedFirmwareAcquisitionError.invalidStagingParent(canonicalParent.path)
      }

      let bundleName = "firmware-bundle-\(UUID().uuidString.lowercased())"
      guard mkdirat(parentFD, bundleName, 0o700) == 0 else {
        throw PrivilegedFirmwareAcquisitionError.stagingWriteFailed(
          path: bundleName,
          errno: errno
        )
      }

      var committed = false
      defer {
        if !committed {
          FirmwareBundlePOSIX.removeTreeDescriptorRelative(parentFD: parentFD, name: bundleName)
          _ = fsync(parentFD)
        }
      }

      let bundleFD = openat(
        parentFD,
        bundleName,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard bundleFD >= 0 else {
        throw PrivilegedFirmwareAcquisitionError.stagingWriteFailed(
          path: bundleName,
          errno: errno
        )
      }
      defer { Darwin.close(bundleFD) }

      guard fchmod(bundleFD, 0o700) == 0, fsync(bundleFD) == 0, fsync(parentFD) == 0 else {
        throw PrivilegedFirmwareAcquisitionError.stagingWriteFailed(
          path: bundleName,
          errno: errno
        )
      }

      var writer = StagingBundleWriter(
        rootFD: bundleFD,
        expectedOwner: expectedOwner,
        limits: limits
      )

      let isNeo = request.host.deviceClass == "j700ap"
      let requiredPeripherals = Set(request.host.requiredPeripherals)
      let neoTouchIDRequired = requiredPeripherals.contains(.touchID)
      let neoRadioRequired = !requiredPeripherals.isDisjoint(with: [.radio, .wifi, .bluetooth])

      // 1. Capture IORegistry snapshots FIRST so `arm-io`/`spi2` gates ISC/Mesa
      // acquisition on MacBook Neo (B1: never touch ISC/Mesa when SPI2 is absent!).
      var chosenPlist: FirmwareCapturedFile?
      var exbrightLSCIPlist: FirmwareCapturedFile?
      var alsPlist: FirmwareCapturedFile?
      var wlanPlist: FirmwareCapturedFile?
      var armIOSPI2Plist: FirmwareCapturedFile?
      var rawArmIOSPI2Data: Data?

      var seenKinds: Set<IORegSnapshotKind> = []
      for kind in request.requestedIORegSnapshots {
        guard seenKinds.insert(kind).inserted else { continue }
        let snapshotData: Data?
        do {
          snapshotData = try reader.readIORegSnapshot(
            kind,
            maxBytes: limits.maxFactoryMetadataFileBytes
          )
        } catch {
          // B7(f) / R2-B2: Do not abort acquisition if an optional Neo snapshot
          // hits a recoverable unavailability error; security/integrity errors
          // always fail fatal.
          let isOptionalNeoSnapshot =
            (isNeo && kind == .chosen && !neoRadioRequired)
            || (isNeo && kind == .armIOSPI2 && !neoTouchIDRequired)
          if isOptionalNeoSnapshot && isRecoverableOptionalError(error) {
            continue
          }
          throw error
        }
        let effectiveData: Data?
        if let data = snapshotData {
          effectiveData = data
        } else if !isNeo && kind == .wlan {
          // Record a successful empty WLAN IORegistry query explicitly so offline
          // parsers can distinguish "no Broadcom radio present" from "missing snapshot".
          effectiveData = Data(
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0"><array/></plist>
            """.utf8
          )
        } else {
          effectiveData = nil
        }
        if let data = effectiveData {
          guard !data.isEmpty else {
            if isNeo && kind == .chosen && !neoRadioRequired { continue }
            if isNeo && kind == .armIOSPI2 && !neoTouchIDRequired { continue }
            throw PrivilegedFirmwareAcquisitionError.emptyInput(
              "ioreg_snapshots/\(kind.bundleFileName)"
            )
          }
          if kind == .armIOSPI2 {
            rawArmIOSPI2Data = data
          }
          let captured = try writer.writeFile(
            relativePath: "ioreg_snapshots/\(kind.bundleFileName)",
            data: data,
            category: .ioregSnapshot,
            perFileLimit: limits.maxFactoryMetadataFileBytes
          )
          switch kind {
          case .chosen: chosenPlist = captured
          case .exbrightLSCI: exbrightLSCIPlist = captured
          case .als: alsPlist = captured
          case .wlan: wlanPlist = captured
          case .armIOSPI2: armIOSPI2Plist = captured
          }
        }
      }

      // Determine whether ISC/Mesa acquisition should execute on j700ap.
      let shouldCollectMesa: Bool
      if isNeo && (request.collectISCPartition || request.collectMesaFactoryRecords) {
        if let spi2Bytes = rawArmIOSPI2Data,
          let hasSPI2 = Self.parseHasBuiltinSPI2(from: spi2Bytes)
        {
          shouldCollectMesa = hasSPI2
        } else {
          // Missing or unparseable arm_io_spi2: skip ISC/Mesa capture here; the
          // offline worker will enforce required vs optional Touch ID failure.
          shouldCollectMesa = false
        }
      } else {
        shouldCollectMesa = request.collectISCPartition || request.collectMesaFactoryRecords
      }

      // 2. Carve ONLY the bounded FSCl/FSC2 calibration from Apple_APFS_ISC
      // in memory (NEVER persisting the raw partition image onto disk!).
      var mesaCalibrationFile: FirmwareCapturedFile?
      if request.collectISCPartition && shouldCollectMesa {
        do {
          if let rawISC = try reader.readISCPartitionImage(
            maxBytes: limits.maxISCPartitionScanBytes
          ) {
            guard !rawISC.isEmpty else {
              throw PrivilegedFirmwareAcquisitionError.emptyInput(
                "isc_factory/mesa_calibration.der"
              )
            }
            guard UInt64(rawISC.count) <= limits.maxISCPartitionScanBytes else {
              throw PrivilegedFirmwareAcquisitionError.byteLimitExceeded(
                category: .iscFactory,
                bytes: UInt64(rawISC.count),
                limit: limits.maxISCPartitionScanBytes
              )
            }
            let carved: Data
            do {
              carved = try MesaCalibrationCarver.extractSingleCalibration(from: rawISC)
            } catch let error as FirmwareAcquisitionManifestError {
              throw PrivilegedFirmwareAcquisitionError.invalidMesaCalibration(
                String(describing: error)
              )
            }
            mesaCalibrationFile = try writer.writeFile(
              relativePath: "isc_factory/mesa_calibration.der",
              data: carved,
              category: .iscFactory,
              perFileLimit: limits.maxFactoryMetadataFileBytes
            )
          }
        } catch {
          if isNeo && !neoTouchIDRequired && isRecoverableOptionalError(error) {
            mesaCalibrationFile = nil
          } else {
            throw error
          }
        }
      }

      var sealFile: FirmwareCapturedFile?
      var trustObjectFile: FirmwareCapturedFile?
      var trustObjectCurrentFile: FirmwareCapturedFile?
      var hmcaFiles: [FirmwareCapturedFile] = []
      var bwc2File: FirmwareCapturedFile?
      var bwclFile: FirmwareCapturedFile?
      var adclFile: FirmwareCapturedFile?
      var dcfgFile: FirmwareCapturedFile?
      var gpcdFile: FirmwareCapturedFile?

      let effectiveCollectMesaFactory = request.collectMesaFactoryRecords && shouldCollectMesa
      let needsFactoryListing =
        effectiveCollectMesaFactory || request.collectBWC2Record || request.collectHmCARecords
        || request.collectWave2FactoryRecords || !explicitFactoryNames.isEmpty
      if needsFactoryListing {
        let hasMandatoryFactoryConsumer =
          request.collectHmCARecords || !explicitFactoryNames.isEmpty
          || (effectiveCollectMesaFactory && (!isNeo || neoTouchIDRequired))
          || (request.collectBWC2Record && (!isNeo || neoRadioRequired))
        let factoryListingOnlyOptionalNeo = !hasMandatoryFactoryConsumer
        let entries: [LiveFactoryEntryDescriptor]
        do {
          entries = try reader.listFactoryDataEntries()
        } catch {
          if factoryListingOnlyOptionalNeo && isRecoverableOptionalError(error) {
            entries = []
          } else {
            throw error
          }
        }
        try captureFactoryEntries(
          entries,
          request: request,
          collectMesaFactory: effectiveCollectMesaFactory,
          explicitFactoryNames: explicitFactoryNames,
          isNeo: isNeo,
          neoTouchIDRequired: neoTouchIDRequired,
          neoRadioRequired: neoRadioRequired,
          reader: reader,
          writer: &writer,
          sealFile: &sealFile,
          trustObjectFile: &trustObjectFile,
          trustObjectCurrentFile: &trustObjectCurrentFile,
          hmcaFiles: &hmcaFiles,
          bwc2File: &bwc2File,
          bwclFile: &bwclFile,
          adclFile: &adclFile,
          dcfgFile: &dcfgFile,
          gpcdFile: &gpcdFile
        )
      }

      let iscSection = ISCFactoryCaptureSection(
        mesaCalibrationRecord: mesaCalibrationFile,
        sealRecord: sealFile,
        trustObject: trustObjectFile,
        trustObjectCurrent: trustObjectCurrentFile,
        hmcaRecords: hmcaFiles,
        bwclRecord: bwclFile,
        adclRecord: adclFile,
        dcfgRecord: dcfgFile,
        gpcdRecord: gpcdFile
      )

      let ioregSection = IORegSnapshotsCaptureSection(
        chosenPlist: chosenPlist,
        exbrightLSCIPlist: exbrightLSCIPlist,
        alsPlist: alsPlist,
        wlanPlist: wlanPlist,
        armIOSPI2Plist: armIOSPI2Plist,
        bwc2Record: bwc2File
      )

      // 3. Recovery inputs
      let liveRecovery = try reader.readRecoveryInputs(maxBytes: limits.maxRecoveryInputsBytes)
      let recoveryWiFi = try captureSources(
        liveRecovery.wifiFiles,
        prefix: "recovery_inputs/wifi",
        category: .recoveryInput,
        section: "recovery_inputs.wifi_files",
        writer: &writer,
        allowPredicate: { FirmwareAcquisitionManifest.isAllowlistedWiFiRelativePath($0) }
      )
      let recoveryBT = try captureSources(
        liveRecovery.bluetoothFiles,
        prefix: "recovery_inputs/bluetooth",
        category: .recoveryInput,
        section: "recovery_inputs.bluetooth_files",
        writer: &writer
      )
      let recoveryCamera = try captureSources(
        liveRecovery.cameraDaemons,
        prefix: "recovery_inputs",
        category: .recoveryInput,
        section: "recovery_inputs.camera_daemons",
        writer: &writer,
        allowPredicate: { FirmwareAcquisitionManifest.isAllowlistedCameraDaemonRelativePath($0) }
      )
      let recoveryMT = try captureSources(
        liveRecovery.multitouchFiles,
        prefix: "recovery_inputs/multitouch",
        category: .recoveryInput,
        section: "recovery_inputs.multitouch_files",
        writer: &writer
      )
      let recoveryKernel = try captureSources(
        liveRecovery.kernelFiles,
        prefix: "recovery_inputs/kernel",
        category: .recoveryInput,
        section: "recovery_inputs.kernel_files",
        writer: &writer
      )
      let recoveryALS = try captureSources(
        liveRecovery.alsFiles,
        prefix: "recovery_inputs/als",
        category: .recoveryInput,
        section: "recovery_inputs.als_files",
        writer: &writer
      )
      let recoveryASMedia = try captureSources(
        liveRecovery.asmediaFiles,
        prefix: "recovery_inputs/asmedia",
        category: .recoveryInput,
        section: "recovery_inputs.asmedia_files",
        writer: &writer
      )
      let recoverySection = RecoveryInputsCaptureSection(
        wifiFiles: recoveryWiFi,
        wifiAliases: liveRecovery.wifiAliases,
        bluetoothFiles: recoveryBT,
        cameraDaemons: recoveryCamera,
        multitouchFiles: recoveryMT,
        kernelFiles: recoveryKernel,
        alsFiles: recoveryALS,
        asmediaFiles: recoveryASMedia
      )

      // 4. IPSW inputs (FUD/IM4P/kernelcache + pinned Apple 25G83 Neo radio inputs)
      let liveIPSW = try reader.readIPSWInputs(maxBytes: limits.maxIPSWInputsBytes)
      let fudFiles = try captureSources(
        liveIPSW.fudFirmwareFiles,
        prefix: "ipsw_inputs/fud_firmware",
        category: .ipswInput,
        section: "ipsw_inputs.fud_firmware_files",
        writer: &writer,
        allowPredicate: { $0.hasSuffix(".im4p") }
      )
      var kernelcacheFile: FirmwareCapturedFile?
      if let kc = liveIPSW.kernelcache {
        let capturedList = try captureSources(
          [kc],
          prefix: "ipsw_inputs/kernelcache",
          category: .ipswInput,
          section: "ipsw_inputs.kernelcache",
          writer: &writer,
          allowPredicate: {
            ($0.split(separator: "/").last.map(String.init) ?? "").hasPrefix("kernelcache.")
          }
        )
        kernelcacheFile = capturedList.first
      }
      let radio25G83Files = try capturePinned25G83Sources(
        liveIPSW.pinnedRadio25G83Files,
        writer: &writer
      )
      let audioTuningFiles = try captureSources(
        liveIPSW.audioTuningFiles,
        prefix: "ipsw_inputs/audio_tuning",
        category: .ipswInput,
        section: "ipsw_inputs.audio_tuning_files",
        writer: &writer,
        allowPredicate: {
          FirmwareAcquisitionManifest.isAllowlistedAudioTuningRelativePath($0)
        }
      )
      let displayCalibrationFiles = try captureSources(
        liveIPSW.displayCalibrationFiles,
        prefix: "ipsw_inputs/display_calibration",
        category: .ipswInput,
        section: "ipsw_inputs.display_calibration_files",
        writer: &writer,
        allowPredicate: {
          FirmwareAcquisitionManifest.isAllowlistedDisplayCalibrationRelativePath($0)
        }
      )
      var displayVendorFile: FirmwareCapturedFile?
      if let dven = liveIPSW.displayVendorCalibration {
        let captured = try captureSources(
          [dven],
          prefix: "ipsw_inputs/display_calibration",
          category: .ipswInput,
          section: "ipsw_inputs.display_vendor_calibration",
          writer: &writer,
          allowPredicate: { $0 == "ipsw_inputs/display_calibration/dven.im4p" }
        )
        displayVendorFile = captured.first
      }
      var ispANEFile: FirmwareCapturedFile?
      if let isp = liveIPSW.ispANEFile {
        let captured = try captureSources(
          [isp],
          prefix: "ipsw_inputs/isp_ane",
          category: .ipswInput,
          section: "ipsw_inputs.isp_ane_file",
          writer: &writer,
          allowPredicate: { $0 == "ipsw_inputs/isp_ane/ispane.afpp" }
        )
        ispANEFile = captured.first
      }
      let centauriFiles = try captureSources(
        liveIPSW.centauriFiles,
        prefix: "ipsw_inputs/centauri",
        category: .ipswInput,
        section: "ipsw_inputs.centauri_files",
        writer: &writer,
        allowPredicate: {
          FirmwareAcquisitionManifest.isAllowlistedCentauriRelativePath(
            $0,
            deviceClass: request.host.deviceClass
          )
        }
      )
      var touchscreenFile: FirmwareCapturedFile?
      if let touch = liveIPSW.touchscreenFirmware {
        let captured = try captureSources(
          [touch],
          prefix: "ipsw_inputs/touchscreen",
          category: .ipswInput,
          section: "ipsw_inputs.touchscreen_firmware",
          writer: &writer,
          allowPredicate: { $0 == "ipsw_inputs/touchscreen/touch_asic_fw.im4p" }
        )
        touchscreenFile = captured.first
      }
      let ipswSection = IPSWInputsCaptureSection(
        fudFirmwareFiles: fudFiles,
        kernelcache: kernelcacheFile,
        pinnedRadio25G83Files: radio25G83Files,
        audioTuningFiles: audioTuningFiles,
        displayCalibrationFiles: displayCalibrationFiles,
        displayVendorCalibration: displayVendorFile,
        ispANEFile: ispANEFile,
        centauriFiles: centauriFiles,
        touchscreenFirmware: touchscreenFile
      )

      // 5. Installed-system Wi-Fi fallback tree (strictly read-only source volume)
      var systemWiFiSection = InstalledSystemWiFiCaptureSection()
      if request.collectInstalledSystemWiFi,
        let liveSystemWiFi = try reader.readInstalledSystemWiFi(
          maxBytes: limits.maxInstalledSystemWiFiBytes
        )
      {
        if (!liveSystemWiFi.files.isEmpty || !liveSystemWiFi.wifiAliases.isEmpty)
          && !liveSystemWiFi.sourceVolumeReadOnly
        {
          throw PrivilegedFirmwareAcquisitionError.nonReadOnlySystemWiFiVolume
        }
        let sysFiles = try captureSources(
          liveSystemWiFi.files,
          prefix: "installed_system_wifi",
          category: .installedSystemWiFi,
          section: "installed_system_wifi.files",
          writer: &writer,
          allowPredicate: { FirmwareAcquisitionManifest.isAllowlistedWiFiRelativePath($0) }
        )
        systemWiFiSection = InstalledSystemWiFiCaptureSection(
          sourceVolumeReadOnly: liveSystemWiFi.sourceVolumeReadOnly,
          files: sysFiles,
          wifiAliases: liveSystemWiFi.wifiAliases
        )
      }

      let manifest = FirmwareAcquisitionManifest(
        schemaVersion: FirmwareAcquisitionManifest.currentSchemaVersion,
        host: request.host,
        iscFactory: iscSection,
        ioregSnapshots: ioregSection,
        recoveryInputs: recoverySection,
        ipswInputs: ipswSection,
        installedSystemWiFi: systemWiFiSection
      )
      let manifestData = try manifest.canonicalJSONData()
      guard UInt64(manifestData.count) <= limits.maxManifestBytes else {
        throw PrivilegedFirmwareAcquisitionError.totalByteLimitExceeded(
          bytes: UInt64(manifestData.count),
          limit: limits.maxManifestBytes
        )
      }
      try writer.writeManifestAtomically(manifestData)
      guard fsync(bundleFD) == 0, fsync(parentFD) == 0 else {
        throw PrivilegedFirmwareAcquisitionError.stagingWriteFailed(
          path: canonicalParent.path,
          errno: errno
        )
      }

      let bundleURL = canonicalParent.appendingPathComponent(bundleName, isDirectory: true)
      let verifiedBundle: AcquiredFirmwareBundle
      do {
        verifiedBundle = try FirmwareAcquisitionManifest.validateBundle(
          at: bundleURL,
          expectedOwner: expectedOwner,
          limits: limits,
          pinned25G83RadioPins: pinned25G83RadioPins
        )
      } catch let error as FirmwareAcquisitionManifestError {
        throw PrivilegedFirmwareAcquisitionError.postWriteValidationFailed(error)
      }
      committed = true
      return verifiedBundle
    }

    /// Unified fail-closed classifier for optional Neo peripheral acquisition
    /// failures: defaults to fatal (`false`) for any unfamiliar error type and
    /// explicitly allowlists ONLY recoverable optional peripheral validation
    /// errors and standard read-unavailability I/O errors so security/integrity
    /// errors (including `FirmwareAcquisitionManifestError`) can never be
    /// downgraded to optional warnings.
    private func isRecoverableOptionalError(_ error: any Error) -> Bool {
      if let acqError = error as? PrivilegedFirmwareAcquisitionError {
        switch acqError {
        case .invalidMesaCalibration, .ambiguousFactoryRecord, .trustObjectValidationFailed,
          .emptyInput:
          return true
        default:
          return false
        }
      }
      if let posix = error as? POSIXError {
        switch posix.code {
        case .ENOENT, .ENXIO, .EIO, .ENODEV, .EACCES, .ENOTDIR:
          return true
        default:
          return false
        }
      }
      if let cocoa = error as? CocoaError {
        switch cocoa.code {
        case .fileNoSuchFile, .fileReadNoSuchFile, .fileReadNoPermission, .fileReadUnknown,
          .fileReadInapplicableStringEncoding, .fileReadCorruptFile:
          return true
        default:
          return false
        }
      }
      return false
    }

    private func captureFactoryEntries(
      _ entries: [LiveFactoryEntryDescriptor],
      request: FirmwareAcquisitionRequest,
      collectMesaFactory: Bool,
      explicitFactoryNames: Set<String>,
      isNeo: Bool,
      neoTouchIDRequired: Bool,
      neoRadioRequired: Bool,
      reader: any LiveFirmwareInputReading,
      writer: inout StagingBundleWriter,
      sealFile: inout FirmwareCapturedFile?,
      trustObjectFile: inout FirmwareCapturedFile?,
      trustObjectCurrentFile: inout FirmwareCapturedFile?,
      hmcaFiles: inout [FirmwareCapturedFile],
      bwc2File: inout FirmwareCapturedFile?,
      bwclFile: inout FirmwareCapturedFile?,
      adclFile: inout FirmwareCapturedFile?,
      dcfgFile: inout FirmwareCapturedFile?,
      gpcdFile: inout FirmwareCapturedFile?
    ) throws {
      var sealCandidates: [LiveFactoryEntryDescriptor] = []
      var trustNamedCandidates: [LiveFactoryEntryDescriptor] = []
      var trustCurrentCandidate: LiveFactoryEntryDescriptor?
      var bwc2Candidates: [LiveFactoryEntryDescriptor] = []
      var hmcaCandidates: [LiveFactoryEntryDescriptor] = []
      var bwclCandidates: [LiveFactoryEntryDescriptor] = []
      var adclCandidates: [LiveFactoryEntryDescriptor] = []
      var dcfgCandidates: [LiveFactoryEntryDescriptor] = []
      var gpcdCandidates: [LiveFactoryEntryDescriptor] = []
      var foundExplicit: Set<String> = []

      for entry in entries.sorted(by: { $0.name < $1.name }) {
        // Strictly ignore non-allowlisted live factory records (including MSRk-*,
        // root_key, appv-*, fCfg-*, etc.) without ever reading their bytes.
        guard Self.isAllowlistedFactoryRecordName(entry.name) else {
          continue
        }
        let explicitlyRequested = explicitFactoryNames.contains(entry.name)
        let wantsSeal =
          (collectMesaFactory || explicitlyRequested)
          && FirmwareAcquisitionManifest.isAllowlistedSealName(entry.name)
        let wantsTrustNamed =
          (collectMesaFactory || explicitlyRequested)
          && FirmwareAcquisitionManifest.allowlistedTrustObjectDigest(entry.name) != nil
        let wantsTrustCurrent =
          (collectMesaFactory || explicitlyRequested) && entry.name == "trustobject-current"
        let wantsBWC2 =
          (request.collectBWC2Record || explicitlyRequested)
          && FirmwareAcquisitionManifest.isAllowlistedBWC2Name(entry.name)
        let wantsHmCA =
          (request.collectHmCARecords || explicitlyRequested)
          && FirmwareAcquisitionManifest.isAllowlistedHmCAName(entry.name)
        let wantsBWCl =
          (explicitlyRequested || (request.collectWave2FactoryRecords && !isNeo))
          && FirmwareAcquisitionManifest.isAllowlistedWave2FactoryName(entry.name, prefix: "BWCl-")
        let wantsADCL =
          (explicitlyRequested || request.collectWave2FactoryRecords)
          && FirmwareAcquisitionManifest.isAllowlistedWave2FactoryName(entry.name, prefix: "ADCL-")
        let wantsDCfg =
          (explicitlyRequested || request.collectWave2FactoryRecords)
          && FirmwareAcquisitionManifest.isAllowlistedWave2FactoryName(entry.name, prefix: "dCfg-")
        let wantsGpCD =
          (explicitlyRequested || request.collectWave2FactoryRecords)
          && FirmwareAcquisitionManifest.isAllowlistedWave2FactoryName(entry.name, prefix: "GpCD-")

        guard
          wantsSeal || wantsTrustNamed || wantsTrustCurrent || wantsBWC2 || wantsHmCA
            || wantsBWCl || wantsADCL || wantsDCfg || wantsGpCD
        else {
          continue
        }
        if entry.isSymlink {
          if explicitlyRequested || wantsSeal || wantsTrustNamed || wantsTrustCurrent || wantsBWC2
            || wantsHmCA
          {
            throw PrivilegedFirmwareAcquisitionError.symlinkInputRejected(entry.name)
          }
          continue
        }
        guard entry.isRegularFile else {
          if explicitlyRequested || wantsSeal || wantsTrustNamed || wantsTrustCurrent || wantsBWC2
            || wantsHmCA
          {
            throw PrivilegedFirmwareAcquisitionError.nonRegularInputRejected(entry.name)
          }
          continue
        }
        if explicitlyRequested {
          foundExplicit.insert(entry.name)
        }

        if wantsSeal {
          sealCandidates.append(entry)
        } else if wantsTrustNamed {
          trustNamedCandidates.append(entry)
        } else if wantsTrustCurrent {
          if trustCurrentCandidate != nil {
            throw PrivilegedFirmwareAcquisitionError.ambiguousFactoryRecord(
              kind: "trustobject-current",
              count: 2
            )
          }
          trustCurrentCandidate = entry
        } else if wantsBWC2 {
          bwc2Candidates.append(entry)
        } else if wantsHmCA {
          hmcaCandidates.append(entry)
        } else if wantsBWCl {
          bwclCandidates.append(entry)
        } else if wantsADCL {
          adclCandidates.append(entry)
        } else if wantsDCfg {
          dcfgCandidates.append(entry)
        } else if wantsGpCD {
          gpcdCandidates.append(entry)
        }
      }

      // N1: Every explicitly requested allowlisted factory record must exist.
      for missingName in explicitFactoryNames.subtracting(foundExplicit).sorted() {
        throw PrivilegedFirmwareAcquisitionError.missingExplicitFactoryRecord(missingName)
      }

      if !sealCandidates.isEmpty || !trustNamedCandidates.isEmpty || trustCurrentCandidate != nil {
        let mustFailMesa = !isNeo || neoTouchIDRequired || !explicitFactoryNames.isEmpty
        var stagedSeal: (name: String, bytes: Data)?
        var stagedTrustNamed: (name: String, bytes: Data)?
        var stagedTrustCurrent: Data?
        var mesaValidationSucceeded = false

        // R2-B1: Read and validate ALL Mesa factory entries in memory FIRST so
        // an optional Touch ID failure never leaves an unlisted file on disk.
        do {
          if sealCandidates.count > 1 {
            throw PrivilegedFirmwareAcquisitionError.ambiguousFactoryRecord(
              kind: "seal-*",
              count: sealCandidates.count
            )
          }
          if let seal = sealCandidates.first {
            let bytes = try readBoundedFactoryEntry(seal, reader: reader)
            stagedSeal = (name: seal.name, bytes: bytes)
          }

          if let current = trustCurrentCandidate {
            let currentBytes = try readBoundedFactoryEntry(current, reader: reader)
            let currentDigest = SHA256.hash(data: currentBytes).map { String(format: "%02x", $0) }
              .joined()
            let matching = trustNamedCandidates.filter {
              FirmwareAcquisitionManifest.allowlistedTrustObjectDigest($0.name) == currentDigest
            }
            guard let named = matching.first else {
              throw PrivilegedFirmwareAcquisitionError.trustObjectValidationFailed(
                "no named trustobject-<sha256> matches trustobject-current"
              )
            }
            let namedBytes = try readBoundedFactoryEntry(named, reader: reader)
            guard namedBytes == currentBytes else {
              throw PrivilegedFirmwareAcquisitionError.trustObjectValidationFailed(
                "trustobject-current bytes differ from named \(named.name)"
              )
            }
            stagedTrustNamed = (name: named.name, bytes: namedBytes)
            stagedTrustCurrent = currentBytes
          } else if !trustNamedCandidates.isEmpty {
            guard trustNamedCandidates.count == 1, let sole = trustNamedCandidates.first else {
              throw PrivilegedFirmwareAcquisitionError.ambiguousFactoryRecord(
                kind: "trustobject-*",
                count: trustNamedCandidates.count
              )
            }
            let namedBytes = try readBoundedFactoryEntry(sole, reader: reader)
            let actualDigest = SHA256.hash(data: namedBytes).map { String(format: "%02x", $0) }
              .joined()
            let expectedDigest = FirmwareAcquisitionManifest.allowlistedTrustObjectDigest(sole.name)
            guard actualDigest == expectedDigest else {
              throw PrivilegedFirmwareAcquisitionError.trustObjectValidationFailed(
                "trustobject digest does not match filename \(sole.name)"
              )
            }
            stagedTrustNamed = (name: sole.name, bytes: namedBytes)
          }
          mesaValidationSucceeded = true
        } catch {
          if !mustFailMesa && isRecoverableOptionalError(error) {
            sealFile = nil
            trustObjectFile = nil
            trustObjectCurrentFile = nil
          } else {
            throw error
          }
        }

        if mesaValidationSucceeded {
          if let seal = stagedSeal {
            sealFile = try writer.writeFile(
              relativePath: "isc_factory/factory/\(seal.name)",
              data: seal.bytes,
              category: .iscFactory,
              perFileLimit: limits.maxFactoryMetadataFileBytes
            )
          }
          if let named = stagedTrustNamed {
            trustObjectFile = try writer.writeFile(
              relativePath: "isc_factory/factory/\(named.name)",
              data: named.bytes,
              category: .iscFactory,
              perFileLimit: limits.maxFactoryMetadataFileBytes
            )
          }
          if let currentBytes = stagedTrustCurrent {
            trustObjectCurrentFile = try writer.writeFile(
              relativePath: "isc_factory/factory/trustobject-current",
              data: currentBytes,
              category: .iscFactory,
              perFileLimit: limits.maxFactoryMetadataFileBytes
            )
          }
        }
      }

      if !bwc2Candidates.isEmpty {
        let mustFailRadio = !isNeo || neoRadioRequired || !explicitFactoryNames.isEmpty
        var stagedBWC2: (name: String, bytes: Data)?
        do {
          if bwc2Candidates.count > 1 {
            throw PrivilegedFirmwareAcquisitionError.ambiguousFactoryRecord(
              kind: "BWC2-*",
              count: bwc2Candidates.count
            )
          }
          if let bwc2 = bwc2Candidates.first {
            let bytes = try readBoundedFactoryEntry(bwc2, reader: reader)
            stagedBWC2 = (name: bwc2.name, bytes: bytes)
          }
        } catch {
          if !mustFailRadio && isRecoverableOptionalError(error) {
            bwc2File = nil
          } else {
            throw error
          }
        }
        if let bwc2 = stagedBWC2 {
          bwc2File = try writer.writeFile(
            relativePath: "ioreg_snapshots/\(bwc2.name)",
            data: bwc2.bytes,
            category: .ioregSnapshot,
            perFileLimit: limits.maxFactoryMetadataFileBytes
          )
        }
      }

      for hmca in hmcaCandidates {
        let bytes = try readBoundedFactoryEntry(hmca, reader: reader)
        let file = try writer.writeFile(
          relativePath: "isc_factory/hmca/\(hmca.name)",
          data: bytes,
          category: .iscFactory,
          perFileLimit: limits.maxFactoryMetadataFileBytes
        )
        hmcaFiles.append(file)
      }

      // Optional Wave 2 factory records: only capture when unambiguous and readable.
      func captureOptionalWave2(
        _ candidates: [LiveFactoryEntryDescriptor],
        prefix: String
      ) throws -> FirmwareCapturedFile? {
        let isExplicit = candidates.contains { explicitFactoryNames.contains($0.name) }
        guard !candidates.isEmpty else { return nil }
        guard candidates.count == 1, let sole = candidates.first else {
          if isExplicit {
            throw PrivilegedFirmwareAcquisitionError.ambiguousFactoryRecord(
              kind: "\(prefix)*",
              count: candidates.count
            )
          }
          return nil
        }
        let bytes: Data
        do {
          bytes = try readBoundedFactoryEntry(
            sole,
            reader: reader,
            maxBytes: UInt64(DisplayCalibrationFirmware.maximumRecordBytes)
          )
        } catch {
          if isExplicit { throw error }
          return nil
        }
        return try writer.writeFile(
          relativePath: "isc_factory/factory/\(sole.name)",
          data: bytes,
          category: .iscFactory,
          perFileLimit: UInt64(DisplayCalibrationFirmware.maximumRecordBytes)
        )
      }
      bwclFile = try captureOptionalWave2(bwclCandidates, prefix: "BWCl-")
      adclFile = try captureOptionalWave2(adclCandidates, prefix: "ADCL-")
      dcfgFile = try captureOptionalWave2(dcfgCandidates, prefix: "dCfg-")
      gpcdFile = try captureOptionalWave2(gpcdCandidates, prefix: "GpCD-")
    }

    private func readBoundedFactoryEntry(
      _ entry: LiveFactoryEntryDescriptor,
      reader: any LiveFirmwareInputReading,
      maxBytes: UInt64? = nil
    ) throws -> Data {
      let limit = maxBytes ?? limits.maxFactoryMetadataFileBytes
      guard entry.sizeBytes > 0 else {
        throw PrivilegedFirmwareAcquisitionError.emptyInput(entry.name)
      }
      guard entry.sizeBytes <= limit else {
        throw PrivilegedFirmwareAcquisitionError.byteLimitExceeded(
          category: .iscFactory,
          bytes: entry.sizeBytes,
          limit: limit
        )
      }
      let bytes = try reader.readFactoryDataEntry(
        named: entry.name,
        maxBytes: limit
      )
      guard !bytes.isEmpty else {
        throw PrivilegedFirmwareAcquisitionError.emptyInput(entry.name)
      }
      guard UInt64(bytes.count) <= limit else {
        throw PrivilegedFirmwareAcquisitionError.byteLimitExceeded(
          category: .iscFactory,
          bytes: UInt64(bytes.count),
          limit: limit
        )
      }
      return bytes
    }

    private func capturePinned25G83Sources(
      _ sources: [LiveCapturedFileSource],
      writer: inout StagingBundleWriter
    ) throws -> [FirmwareCapturedFile] {
      let neoSubpaths = sources.compactMap { try? sanitizeSourceRelativePath($0.relativePath) }
      let (neoBuild, activeNeoPins) = FirmwareAcquisitionManifest.selectNeoRadioPinMap(
        forSubpaths: neoSubpaths,
        default25G83Pins: pinned25G83RadioPins
      )
      var captured: [FirmwareCapturedFile] = []
      for source in sources.sorted(by: { $0.relativePath < $1.relativePath }) {
        if source.isSymlink {
          throw PrivilegedFirmwareAcquisitionError.symlinkInputRejected(source.relativePath)
        }
        guard source.isRegularFile else {
          throw PrivilegedFirmwareAcquisitionError.nonRegularInputRejected(source.relativePath)
        }
        let cleaned = try sanitizeSourceRelativePath(source.relativePath)
        let bundleRelPath = "ipsw_inputs/radio_25g83/\(cleaned)"
        if FirmwareAcquisitionManifest.isForbiddenKeyPath(bundleRelPath) {
          throw PrivilegedFirmwareAcquisitionError.forbiddenKeyRequested(source.relativePath)
        }
        guard FirmwareAcquisitionManifest.isAllowlistedPinned25G83RelativePath(bundleRelPath) else {
          throw PrivilegedFirmwareAcquisitionError.disallowedSourceFile(
            section: "ipsw_inputs.pinned_radio_25g83_files",
            path: source.relativePath
          )
        }
        guard let pin = activeNeoPins[cleaned] else {
          throw PrivilegedFirmwareAcquisitionError.unpinned25G83RadioFile(
            path: bundleRelPath,
            detail: "not in pinned Apple \(neoBuild) radio inventory"
          )
        }
        guard UInt64(source.data.count) == pin.sizeBytes else {
          throw PrivilegedFirmwareAcquisitionError.unpinned25G83RadioFile(
            path: bundleRelPath,
            detail:
              "size \(source.data.count) does not match pinned \(neoBuild) size \(pin.sizeBytes)"
          )
        }
        let digest = SHA256.hash(data: source.data).map { String(format: "%02x", $0) }.joined()
        guard digest == pin.sha256 else {
          throw PrivilegedFirmwareAcquisitionError.unpinned25G83RadioFile(
            path: bundleRelPath,
            detail: "sha256 does not match pinned \(neoBuild) digest"
          )
        }
        let record = try writer.writeFile(
          relativePath: bundleRelPath,
          data: source.data,
          category: .ipswInput
        )
        captured.append(record)
      }
      return captured
    }

    private func captureSources(
      _ sources: [LiveCapturedFileSource],
      prefix: String,
      category: FirmwareCaptureCategory,
      section: String,
      writer: inout StagingBundleWriter,
      allowPredicate: ((String) -> Bool)? = nil
    ) throws -> [FirmwareCapturedFile] {
      var captured: [FirmwareCapturedFile] = []
      for source in sources.sorted(by: { $0.relativePath < $1.relativePath }) {
        if source.isSymlink {
          throw PrivilegedFirmwareAcquisitionError.symlinkInputRejected(source.relativePath)
        }
        guard source.isRegularFile else {
          throw PrivilegedFirmwareAcquisitionError.nonRegularInputRejected(source.relativePath)
        }
        let cleaned = try sanitizeSourceRelativePath(source.relativePath)
        let bundleRelPath = "\(prefix)/\(cleaned)"
        if FirmwareAcquisitionManifest.isForbiddenKeyPath(bundleRelPath) {
          throw PrivilegedFirmwareAcquisitionError.forbiddenKeyRequested(source.relativePath)
        }
        if let allowPredicate, !allowPredicate(bundleRelPath) {
          throw PrivilegedFirmwareAcquisitionError.disallowedSourceFile(
            section: section,
            path: source.relativePath
          )
        }
        guard !source.data.isEmpty else {
          throw PrivilegedFirmwareAcquisitionError.emptyInput(bundleRelPath)
        }
        let record = try writer.writeFile(
          relativePath: bundleRelPath,
          data: source.data,
          category: category
        )
        captured.append(record)
      }
      return captured
    }

    private func sanitizeSourceRelativePath(_ raw: String) throws -> String {
      guard !raw.isEmpty,
        !raw.hasPrefix("/"),
        !raw.hasSuffix("/"),
        !raw.contains("\\"),
        !raw.contains("//"),
        raw.utf8.allSatisfy({ $0 >= 0x20 && $0 != 0x7F })
      else {
        throw PrivilegedFirmwareAcquisitionError.unsafeRelativePath(raw)
      }
      let parts = raw.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
      guard !parts.isEmpty else {
        throw PrivilegedFirmwareAcquisitionError.unsafeRelativePath(raw)
      }
      for part in parts {
        guard !part.isEmpty, part != ".", part != "..", !part.hasPrefix(".") else {
          throw PrivilegedFirmwareAcquisitionError.unsafeRelativePath(raw)
        }
      }
      return parts.joined(separator: "/")
    }
  }

  // MARK: - Descriptor-Relative Atomic Staging Writer

  private struct StagingBundleWriter {
    let rootFD: Int32
    let expectedOwner: uid_t
    let limits: FirmwareCaptureLimits
    private var seenLowercasePaths: Set<String> = []
    private var categoryBytes: [FirmwareCaptureCategory: UInt64] = [:]
    private var totalBytes: UInt64 = 0
    private var fileCount: Int = 0

    init(rootFD: Int32, expectedOwner: uid_t, limits: FirmwareCaptureLimits) {
      self.rootFD = rootFD
      self.expectedOwner = expectedOwner
      self.limits = limits
    }

    mutating func writeFile(
      relativePath: String,
      data: Data,
      category: FirmwareCaptureCategory,
      perFileLimit: UInt64? = nil
    ) throws -> FirmwareCapturedFile {
      do {
        try FirmwareAcquisitionManifest.validateRelativeBundlePath(
          relativePath,
          requiredPrefix: category.directoryPrefix
        )
      } catch {
        throw PrivilegedFirmwareAcquisitionError.unsafeRelativePath(relativePath)
      }
      if FirmwareAcquisitionManifest.isForbiddenKeyPath(relativePath) {
        throw PrivilegedFirmwareAcquisitionError.forbiddenKeyRequested(relativePath)
      }
      let size = UInt64(data.count)
      guard size > 0 else {
        throw PrivilegedFirmwareAcquisitionError.emptyInput(relativePath)
      }
      let lower = relativePath.lowercased().decomposedStringWithCanonicalMapping
      guard seenLowercasePaths.insert(lower).inserted else {
        throw PrivilegedFirmwareAcquisitionError.duplicatePath(relativePath)
      }

      fileCount += 1
      guard fileCount <= limits.maxFileCount else {
        throw PrivilegedFirmwareAcquisitionError.fileCountExceeded(
          count: fileCount,
          limit: limits.maxFileCount
        )
      }
      if let perFileLimit, size > perFileLimit {
        throw PrivilegedFirmwareAcquisitionError.byteLimitExceeded(
          category: category,
          bytes: size,
          limit: perFileLimit
        )
      }
      let catLimit = limits.categoryLimit(for: category)
      let (newCat, catOverflow) = (categoryBytes[category] ?? 0).addingReportingOverflow(size)
      if catOverflow || newCat > catLimit {
        throw PrivilegedFirmwareAcquisitionError.byteLimitExceeded(
          category: category,
          bytes: catOverflow ? UInt64.max : newCat,
          limit: catLimit
        )
      }
      let (newTotal, totalOverflow) = totalBytes.addingReportingOverflow(size)
      if totalOverflow || newTotal > limits.maxTotalBundleBytes {
        throw PrivilegedFirmwareAcquisitionError.totalByteLimitExceeded(
          bytes: totalOverflow ? UInt64.max : newTotal,
          limit: limits.maxTotalBundleBytes
        )
      }

      let components = relativePath.split(separator: "/").map(String.init)
      let dirComponents = Array(components.dropLast())
      let leafName = components[components.count - 1]
      let parentFD = try openOrCreatePrivateSubdir(components: dirComponents)
      defer { Darwin.close(parentFD) }

      let digest = try atomicWriteRegularFile(
        dirFD: parentFD,
        fileName: leafName,
        data: data,
        relativePath: relativePath
      )
      categoryBytes[category] = newCat
      totalBytes = newTotal
      return FirmwareCapturedFile(
        relativePath: relativePath,
        sizeBytes: size,
        sha256: digest,
        category: category
      )
    }

    func writeManifestAtomically(_ data: Data) throws {
      _ = try atomicWriteRegularFile(
        dirFD: rootFD,
        fileName: FirmwareAcquisitionManifest.manifestFileName,
        data: data,
        relativePath: FirmwareAcquisitionManifest.manifestFileName
      )
    }

    private func openOrCreatePrivateSubdir(components: [String]) throws -> Int32 {
      var currentFD = dup(rootFD)
      guard currentFD >= 0 else {
        throw PrivilegedFirmwareAcquisitionError.stagingWriteFailed(path: ".", errno: errno)
      }
      for comp in components {
        var createdDir = false
        if mkdirat(currentFD, comp, 0o700) == 0 {
          createdDir = true
        } else if errno != EEXIST {
          let err = errno
          Darwin.close(currentFD)
          throw PrivilegedFirmwareAcquisitionError.stagingWriteFailed(path: comp, errno: err)
        }
        let nextFD = openat(
          currentFD,
          comp,
          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
        )
        if nextFD < 0 {
          let err = errno
          Darwin.close(currentFD)
          throw PrivilegedFirmwareAcquisitionError.stagingWriteFailed(path: comp, errno: err)
        }
        var st = stat()
        guard fstat(nextFD, &st) == 0,
          (st.st_mode & S_IFMT) == S_IFDIR,
          st.st_uid == expectedOwner,
          fchmod(nextFD, 0o700) == 0
        else {
          let err = errno
          Darwin.close(nextFD)
          Darwin.close(currentFD)
          throw PrivilegedFirmwareAcquisitionError.stagingWriteFailed(path: comp, errno: err)
        }
        // B8(a): fsync every newly created intermediate directory and its parent.
        if createdDir {
          if fsync(nextFD) != 0 || fsync(currentFD) != 0 {
            let err = errno
            Darwin.close(nextFD)
            Darwin.close(currentFD)
            throw PrivilegedFirmwareAcquisitionError.stagingWriteFailed(path: comp, errno: err)
          }
        }
        Darwin.close(currentFD)
        currentFD = nextFD
      }
      return currentFD
    }

    private func atomicWriteRegularFile(
      dirFD: Int32,
      fileName: String,
      data: Data,
      relativePath: String
    ) throws -> String {
      let tmpName = ".tmp-\(UUID().uuidString.lowercased())"
      let fd = openat(
        dirFD,
        tmpName,
        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
        0o600
      )
      guard fd >= 0 else {
        throw PrivilegedFirmwareAcquisitionError.stagingWriteFailed(
          path: relativePath,
          errno: errno
        )
      }
      var unlinked = false
      var closed = false
      defer {
        if !closed {
          Darwin.close(fd)
        }
        if !unlinked {
          _ = unlinkat(dirFD, tmpName, 0)
        }
      }

      var hasher = SHA256()
      try data.withUnsafeBytes { rawBuffer in
        guard let base = rawBuffer.baseAddress else { return }
        var written = 0
        while written < rawBuffer.count {
          let chunk = min(1_048_576, rawBuffer.count - written)
          let n = Darwin.write(fd, base.advanced(by: written), chunk)
          if n < 0 {
            if errno == EINTR { continue }
            throw PrivilegedFirmwareAcquisitionError.stagingWriteFailed(
              path: relativePath,
              errno: errno
            )
          }
          if n == 0 {
            throw PrivilegedFirmwareAcquisitionError.stagingWriteFailed(
              path: relativePath,
              errno: EIO
            )
          }
          hasher.update(
            bufferPointer: UnsafeRawBufferPointer(start: base.advanced(by: written), count: n)
          )
          written += n
        }
      }
      guard fchmod(fd, 0o600) == 0, fsync(fd) == 0 else {
        throw PrivilegedFirmwareAcquisitionError.stagingWriteFailed(
          path: relativePath,
          errno: errno
        )
      }
      Darwin.close(fd)
      closed = true

      guard renameatx_np(dirFD, tmpName, dirFD, fileName, UInt32(RENAME_EXCL)) == 0 else {
        throw PrivilegedFirmwareAcquisitionError.stagingWriteFailed(
          path: relativePath,
          errno: errno
        )
      }
      unlinked = true
      guard fsync(dirFD) == 0 else {
        throw PrivilegedFirmwareAcquisitionError.stagingWriteFailed(
          path: relativePath,
          errno: errno
        )
      }
      return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }
  }
#endif
