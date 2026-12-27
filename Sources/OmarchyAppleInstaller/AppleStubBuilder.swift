#if os(macOS)
  import Compression
  import CryptoKit
  import Darwin
  import Foundation
  import OmarchyInstallerSystem
  import RestoreImageCore
  import zlib

  // MARK: - Errors

  public enum AppleStubBuilderError: Error, Equatable, Sendable {
    case invalidRequest(String)
    case targetPartitionNotFound(String)
    case targetPartitionInvalid(String)
    case targetPartitionUUIDMismatch(expected: String, actual: String)
    case targetPartitionGeometryMismatch(String)
    case targetOverlapsSource(String)
    case targetPartitionNotEmpty(String)
    case sourceOSNotFound(String)
    case sourceOSInvalid(String)
    case duplicateAPFSVolumeRole(role: String, volumes: [String])
    case ambiguousAPFSVolumeRoles(volume: String, roles: [String])
    case missingAPFSVolume(role: String)
    case invalidVolumeGroupState(String)
    case disallowedIPSWURL(String)
    case unsafeLocalIPSW(String)
    case ipswDigestMismatch(expected: String, actual: String)
    case pinnedSourceMismatch(build: String, detail: String)
    case ipswArchiveError(String)
    case buildIdentityNotFound(
      deviceClass: String,
      boardID: String,
      chipID: String,
      variant: String,
      behavior: String
    )
    case unsafeRestoreBundlePath(String)
    case unsafeFilesystemPath(String)
    case invalidAdminUserRecoveryInfo(String)
    case aeaDecryptionFailed(String)
    case invalidRecoveryDiskImage(String)
    case ramdiskOwnershipViolation(String)
    case ramdiskOperationFailed(String)
    case ramdiskCleanupFailed(bodyError: String, cleanupError: String)
    case diskutilFailed(command: String, detail: String)
    case mountControlFailed(operation: String, detail: String)
    case step2ConfigurationInvalid(String)
    case ioFailed(operation: String, detail: String)
  }

  // MARK: - Domain Models

  /// Target Apple Silicon Mac identity used to match `BuildManifest.plist`
  /// identities and evaluate compiled security ceilings.
  public struct StubHostIdentity: Equatable, Sendable {
    /// Compiled capability device identifier (e.g. `"apple,j314s"`, `"apple,j700"`).
    public let deviceIdentifier: String
    /// Apple IODeviceTree `compatible` / `BuildManifest.plist` `DeviceClass`
    /// (e.g. `"j314sap"`, `"j700ap"`).
    public let deviceClass: String
    /// `ApBoardID` numeric value (formatted as `0x%02X`).
    public let boardID: UInt32
    /// `ApChipID` numeric value (formatted as `0x%04X`).
    public let chipID: UInt32

    public init(
      deviceIdentifier: String,
      deviceClass: String,
      boardID: UInt32,
      chipID: UInt32
    ) {
      self.deviceIdentifier = deviceIdentifier
      self.deviceClass = deviceClass
      self.boardID = boardID
      self.chipID = chipID
    }

    public var formattedBoardID: String {
      String(format: "0x%02X", boardID)
    }

    public var formattedChipID: String {
      String(format: "0x%04X", chipID)
    }
  }

  /// Source for the Apple IPSW or OTA restore archive.
  public enum StubIPSWSource: Equatable, Sendable {
    /// Authenticated Apple CDN HTTPS IPSW/OTA archive (`updates.cdn-apple.com`).
    case remoteHTTPS(version: String, url: URL)
    /// Private, owner-only (`0400`/`0600`) local IPSW/OTA file with an explicit
    /// SHA-256 pin verified from a single open file descriptor before reading.
    case localPinned(version: String, url: URL, expectedSHA256: SHA256Digest)

    public var version: String {
      switch self {
      case .remoteHTTPS(let version, _), .localPinned(let version, _, _):
        return version
      }
    }

    public var url: URL {
      switch self {
      case .remoteHTTPS(_, let url), .localPinned(_, let url, _):
        return url
      }
    }

    public var isOTA: Bool {
      !url.path.lowercased().hasSuffix(".ipsw")
    }
  }

  /// Complete request for building a bootable Apple Silicon stub volume group.
  public struct StubBuildRequest: Equatable, Sendable {
    public let targetPartition: String
    public let expectedPartitionUUID: String
    public let expectedDisk: String?
    public let expectedOffsetBytes: UInt64?
    public let expectedSizeBytes: UInt64?
    public let sourceOSVolumeGroupUUID: String
    public let host: StubHostIdentity
    public let ipsw: StubIPSWSource
    public let volumeLabel: String
    public let machineOwner: String
    public let installerTitle: String
    public let assetsDirectory: URL?
    public let logoIconData: Data?
    public let receiptDirectory: URL?
    public let fudFirmwareOutputDirectory: URL?
    public let stagingParentDirectory: URL?
    public let expectedPin: FirmwarePin?

    public init(
      targetPartition: String,
      expectedPartitionUUID: String,
      expectedDisk: String? = nil,
      expectedOffsetBytes: UInt64? = nil,
      expectedSizeBytes: UInt64? = nil,
      sourceOSVolumeGroupUUID: String,
      host: StubHostIdentity,
      ipsw: StubIPSWSource,
      volumeLabel: String = "Omarchy",
      machineOwner: String = "",
      installerTitle: String = "Omarchy installer",
      assetsDirectory: URL? = nil,
      logoIconData: Data? = nil,
      receiptDirectory: URL? = nil,
      fudFirmwareOutputDirectory: URL? = nil,
      stagingParentDirectory: URL? = nil,
      expectedPin: FirmwarePin? = nil
    ) {
      self.targetPartition = targetPartition
      self.expectedPartitionUUID = expectedPartitionUUID
      self.expectedDisk = expectedDisk
      self.expectedOffsetBytes = expectedOffsetBytes
      self.expectedSizeBytes = expectedSizeBytes
      self.sourceOSVolumeGroupUUID = sourceOSVolumeGroupUUID
      self.host = host
      self.ipsw = ipsw
      self.volumeLabel = volumeLabel
      self.machineOwner = machineOwner
      self.installerTitle = installerTitle
      self.assetsDirectory = assetsDirectory
      self.logoIconData = logoIconData
      self.receiptDirectory = receiptDirectory
      self.fudFirmwareOutputDirectory = fudFirmwareOutputDirectory
      self.stagingParentDirectory = stagingParentDirectory
      self.expectedPin = expectedPin
    }
  }

  /// Parsed APFS volume record returned by `diskutil apfs list <container> -plist`.
  public struct APFSContainerVolumeRecord: Equatable, Sendable {
    public let deviceIdentifier: String
    public let uuid: String
    public let name: String
    public let roles: [String]
    public let capacityInUseBytes: UInt64?
    public let mountPoint: String?
    public let volumeGroupUUID: String?
    public let isEncrypted: Bool?
    public let isFileVault: Bool?
    public let isLocked: Bool?
    public let hasMalformedEncryptionMetadata: Bool

    public init(
      deviceIdentifier: String,
      uuid: String,
      name: String,
      roles: [String],
      capacityInUseBytes: UInt64? = nil,
      mountPoint: String? = nil,
      volumeGroupUUID: String? = nil,
      isEncrypted: Bool? = nil,
      isFileVault: Bool? = nil,
      isLocked: Bool? = nil,
      hasMalformedEncryptionMetadata: Bool = false
    ) {
      self.deviceIdentifier = deviceIdentifier
      self.uuid = uuid
      self.name = name
      self.roles = roles
      self.capacityInUseBytes = capacityInUseBytes
      self.mountPoint = mountPoint
      self.volumeGroupUUID = volumeGroupUUID
      self.isEncrypted = isEncrypted
      self.isFileVault = isFileVault
      self.isLocked = isLocked
      self.hasMalformedEncryptionMetadata = hasMalformedEncryptionMetadata
    }
  }

  /// Shared APFS volume-role normalization helpers used consistently across
  /// role classification and empty-target admission.
  enum APFSBareStubVolumeRule {
    /// Drops empty role strings so every caller treats `[]` and `[""]`
    /// identically (and `["", "Update"]` identically to `["Update"]`).
    static func normalizedRoles(_ roles: [String]) -> [String] {
      roles.filter { !$0.isEmpty }
    }

    static func isUnroled(_ roles: [String]) -> Bool {
      normalizedRoles(roles).isEmpty
    }

    static func isUpdateOnly(_ roles: [String]) -> Bool {
      normalizedRoles(roles) == ["Update"]
    }

    static func isUngrouped(_ volumeGroupUUID: String?) -> Bool {
      guard let volumeGroupUUID else { return true }
      return volumeGroupUUID.isEmpty
    }

    static func isUngroupedUpdate(roles: [String], volumeGroupUUID: String?) -> Bool {
      isUpdateOnly(roles) && isUngrouped(volumeGroupUUID)
    }

    /// Matched volumes of a bare stub container: one unroled, ungrouped volume
    /// matching `expectedName`, plus at most one ungrouped `Update` volume.
    struct BareStubMatch<Volume> {
      let primary: Volume
      let update: Volume?
    }

    static func matchBareStub<Volume>(
      in volumes: [Volume],
      expectedName: String,
      name: (Volume) -> String,
      roles: (Volume) -> [String],
      volumeGroupUUID: (Volume) -> String?
    ) -> BareStubMatch<Volume>? {
      var primary: Volume?
      var update: Volume?
      for volume in volumes {
        let normalized = normalizedRoles(roles(volume))
        if normalized.isEmpty {
          guard isUngrouped(volumeGroupUUID(volume)), primary == nil else {
            return nil
          }
          primary = volume
        } else if normalized == ["Update"] {
          guard isUngrouped(volumeGroupUUID(volume)), update == nil else {
            return nil
          }
          update = volume
        } else {
          return nil
        }
      }
      guard let primary, name(primary) == expectedName else {
        return nil
      }
      return BareStubMatch(primary: primary, update: update)
    }
  }

  /// Result of validating and classifying APFS volumes by critical role,
  /// explicitly fixing upstream `.28/stub.py:61-69`'s tuple-vs-string duplicate
  /// role lookup bug.
  public struct ClassifiedAPFSContainerRoles: Equatable, Sendable {
    public let preboot: APFSContainerVolumeRecord?
    public let recovery: APFSContainerVolumeRecord?
    public let data: APFSContainerVolumeRecord?
    public let system: APFSContainerVolumeRecord?
    public let update: APFSContainerVolumeRecord?
    public let unroled: [APFSContainerVolumeRecord]

    public init(
      preboot: APFSContainerVolumeRecord?,
      recovery: APFSContainerVolumeRecord?,
      data: APFSContainerVolumeRecord?,
      system: APFSContainerVolumeRecord?,
      update: APFSContainerVolumeRecord? = nil,
      unroled: [APFSContainerVolumeRecord]
    ) {
      self.preboot = preboot
      self.recovery = recovery
      self.data = data
      self.system = system
      self.update = update
      self.unroled = unroled
    }
  }

  /// One manifest asset entry inside the selected `BuildManifest.plist` identity.
  public struct StubManifestAsset: Equatable, Sendable {
    public let manifestKey: String
    public let relativePath: String
    public let isFUDFirmware: Bool
    public let isLoadedByiBoot: Bool
    public let isLoadedByiBootStage1: Bool

    public init(
      manifestKey: String,
      relativePath: String,
      isFUDFirmware: Bool = false,
      isLoadedByiBoot: Bool = false,
      isLoadedByiBootStage1: Bool = false
    ) {
      self.manifestKey = manifestKey
      self.relativePath = relativePath
      self.isFUDFirmware = isFUDFirmware
      self.isLoadedByiBoot = isLoadedByiBoot
      self.isLoadedByiBootStage1 = isLoadedByiBootStage1
    }
  }

  /// Selected IPSW/OTA build identity and filtered `BuildManifest.plist`.
  public struct StubBuildIdentity: Equatable, Sendable {
    public let buildNumber: String
    public let variant: String
    public let restoreBehavior: String
    public let deviceClass: String
    public let boardID: String
    public let chipID: String
    public let baseSystemPath: String
    public let restoreBundlePath: String
    public let manifestAssets: [StubManifestAsset]
    public let filteredBuildManifestPlistData: Data

    public init(
      buildNumber: String,
      variant: String,
      restoreBehavior: String,
      deviceClass: String,
      boardID: String,
      chipID: String,
      baseSystemPath: String,
      restoreBundlePath: String,
      manifestAssets: [StubManifestAsset],
      filteredBuildManifestPlistData: Data
    ) {
      self.buildNumber = buildNumber
      self.variant = variant
      self.restoreBehavior = restoreBehavior
      self.deviceClass = deviceClass
      self.boardID = boardID
      self.chipID = chipID
      self.baseSystemPath = baseSystemPath
      self.restoreBundlePath = restoreBundlePath
      self.manifestAssets = manifestAssets
      self.filteredBuildManifestPlistData = filteredBuildManifestPlistData
    }
  }

  /// Validated record parsed from `AdminUserRecoveryInfo.plist`.
  public struct StubAdminUserRecord: Codable, Equatable, Sendable {
    public let uid: String
    public let realName: String

    enum CodingKeys: String, CodingKey {
      case uid
      case realName = "real_name"
    }

    public init(uid: String, realName: String) {
      self.uid = uid
      self.realName = realName
    }
  }

  /// Versioned stub ownership receipt written atomically (`0600`) to
  /// `asahi/stub_info.json`. Remains compatible with `LegacyAsahiReceiptReader`
  /// and `OmarchyRemovalRecognition` via `vgid` and `os_version`.
  public struct AppleStubOwnershipReceipt: Codable, Equatable, Sendable {
    public static let currentSchemaVersion = 1

    public struct ManifestSummary: Codable, Equatable, Sendable {
      public let buildNumber: String
      public let variant: String
      public let deviceClass: String
      public let boardID: String
      public let chipID: String

      enum CodingKeys: String, CodingKey {
        case buildNumber = "build_number"
        case variant
        case deviceClass = "device_class"
        case boardID = "board_id"
        case chipID = "chip_id"
      }

      public init(
        buildNumber: String,
        variant: String,
        deviceClass: String,
        boardID: String,
        chipID: String
      ) {
        self.buildNumber = buildNumber
        self.variant = variant
        self.deviceClass = deviceClass
        self.boardID = boardID
        self.chipID = chipID
      }
    }

    public let schemaVersion: Int
    public let vgid: String
    public let systemUUID: String
    public let dataUUID: String
    public let prebootUUID: String
    public let recoveryUUID: String
    /// Legacy alias for `systemUUID` read by `LegacyAsahiReceiptReader`.
    public let systemVolumeUUID: String?
    /// Legacy alias for `prebootUUID` read by `LegacyAsahiReceiptReader`.
    public let prebootVGID: String?
    public let bootObjPath: String
    public let osVersion: String
    public let ipswVersion: String
    /// Legacy `SystemVersion.plist` fields preserved for downstream readers.
    public let systemVersion: [String: String]?
    public let manifestInfo: ManifestSummary
    public let adminUsers: [String: StubAdminUserRecord]

    enum CodingKeys: String, CodingKey {
      case schemaVersion = "schema_version"
      case vgid
      case systemUUID = "system_uuid"
      case dataUUID = "data_uuid"
      case prebootUUID = "preboot_uuid"
      case recoveryUUID = "recovery_uuid"
      case systemVolumeUUID = "system_volume_uuid"
      case prebootVGID = "preboot_vgid"
      case bootObjPath = "boot_obj_path"
      case osVersion = "os_version"
      case ipswVersion = "ipsw_version"
      case systemVersion = "system_version"
      case manifestInfo = "manifest_info"
      case adminUsers = "admin_users"
    }

    public init(
      schemaVersion: Int = currentSchemaVersion,
      vgid: String,
      systemUUID: String,
      dataUUID: String,
      prebootUUID: String,
      recoveryUUID: String,
      systemVolumeUUID: String? = nil,
      prebootVGID: String? = nil,
      bootObjPath: String,
      osVersion: String,
      ipswVersion: String,
      systemVersion: [String: String]? = nil,
      manifestInfo: ManifestSummary,
      adminUsers: [String: StubAdminUserRecord]
    ) {
      self.schemaVersion = schemaVersion
      self.vgid = vgid
      self.systemUUID = systemUUID
      self.dataUUID = dataUUID
      self.prebootUUID = prebootUUID
      self.recoveryUUID = recoveryUUID
      self.systemVolumeUUID = systemVolumeUUID ?? systemUUID
      self.prebootVGID = prebootVGID ?? prebootUUID
      self.bootObjPath = bootObjPath
      self.osVersion = osVersion
      self.ipswVersion = ipswVersion
      self.systemVersion = systemVersion
      self.manifestInfo = manifestInfo
      self.adminUsers = adminUsers
    }
  }

  /// One file tracked for `asahi/` installer data archival.
  public struct StubInstallerDataItem: Equatable, Sendable {
    public let sourceURL: URL
    public let archiveFileName: String

    public init(sourceURL: URL, archiveFileName: String) {
      self.sourceURL = sourceURL
      self.archiveFileName = archiveFileName
    }
  }

  /// Complete verified result returned by `AppleStubBuilder.buildStub(_:)`.
  public struct AppleStubBuildResult: Equatable, Sendable {
    public let targetPartition: String
    public let containerReference: String
    public let volumeGroupUUID: String
    public let systemVolumeIdentifier: String
    public let dataVolumeIdentifier: String
    public let prebootVolumeIdentifier: String
    public let recoveryVolumeIdentifier: String
    public let systemVolumeUUID: String
    public let dataVolumeUUID: String
    public let prebootVolumeUUID: String
    public let recoveryVolumeUUID: String
    public let systemMountURL: URL
    public let dataMountURL: URL
    public let prebootMountURL: URL
    public let recoveryMountURL: URL
    public let restoreBundleURL: URL
    public let bootObjectURL: URL
    public let step2ScriptURL: URL
    public let iaPhysicalMediaURL: URL
    public let volumeIconURL: URL
    public let recoveryBaseSystemURL: URL
    public let kernelcacheURL: URL?
    public let selectedIdentity: StubBuildIdentity
    public let adminUsers: [String: StubAdminUserRecord]
    public let installerDataItems: [StubInstallerDataItem]
    public let receipt: AppleStubOwnershipReceipt
    public let receiptURL: URL?
    public let warnings: [String]
  }

  /// `lstat`-based filesystem device and type snapshot used to verify `hdiutil`
  /// mountpoint ownership before detaching.
  public struct StubPathDeviceIdentity: Equatable, Sendable {
    public let deviceID: UInt64
    public let isDirectory: Bool
    public let isSymbolicLink: Bool

    public init(deviceID: UInt64, isDirectory: Bool, isSymbolicLink: Bool) {
      self.deviceID = deviceID
      self.isDirectory = isDirectory
      self.isSymbolicLink = isSymbolicLink
    }
  }

  /// Metadata returned when attaching a disk image via `hdiutil`.
  public struct StubAttachedDiskImage: Equatable, Sendable {
    public let mountPoint: URL
    public let deviceNode: String?

    public init(mountPoint: URL, deviceNode: String? = nil) {
      self.mountPoint = mountPoint
      self.deviceNode = deviceNode
    }
  }

  /// Mount identity queried via `fstatfs` on an already-opened directory
  /// descriptor so temporary read-only empty-volume checks verify both
  /// `MNT_RDONLY` and the backing device node without a pathname TOCTOU window.
  public struct StubMountedVolumeIdentity: Equatable, Sendable {
    public let mountedFromDevice: String
    public let mountPoint: String
    public let isReadOnly: Bool

    public init(mountedFromDevice: String, mountPoint: String, isReadOnly: Bool) {
      self.mountedFromDevice = mountedFromDevice
      self.mountPoint = mountPoint
      self.isReadOnly = isReadOnly
    }
  }

  /// Metadata for a single member inside an IPSW or OTA ZIP archive.
  public struct StubIPSWEntryInfo: Equatable, Sendable {
    public let path: String
    public let uncompressedSize: UInt64
    public let crc32: UInt32
    public let isDirectory: Bool
    public let isSymbolicLink: Bool

    public init(
      path: String,
      uncompressedSize: UInt64,
      crc32: UInt32,
      isDirectory: Bool = false,
      isSymbolicLink: Bool = false
    ) {
      self.path = path
      self.uncompressedSize = uncompressedSize
      self.crc32 = crc32
      self.isDirectory = isDirectory
      self.isSymbolicLink = isSymbolicLink
    }
  }

  // MARK: - Injectable Seam Protocols

  /// Runs `diskutil` plist queries and APFS volume mutations.
  public protocol StubDiskCommandRunning: Sendable {
    func runDiskutilPlist(_ arguments: [String]) throws -> Data
    @discardableResult
    func runDiskutilAction(_ arguments: [String]) throws -> String
  }

  /// Controls APFS volume bootability (`fsctl`), file immutability flags
  /// (`chflags`), Finder custom icon xattrs, and `hdiutil` ramdisk lifecycle.
  public protocol StubMountControlling: Sendable {
    func setAPFSVolumeBootable(mountPath: URL, bootable: Bool) throws
    func isAPFSVolumeBootable(mountPath: URL) throws -> Bool
    func setImmutableFlag(at url: URL, immutable: Bool) throws
    func setFinderCustomIconFlag(at directoryURL: URL) throws
    func attachDiskImage(
      imageURL: URL,
      mountPoint: URL,
      readOnly: Bool
    ) throws -> StubAttachedDiskImage
    func detachDiskImage(mountPoint: URL, force: Bool) throws
    func statDeviceIdentity(at url: URL) throws -> StubPathDeviceIdentity?
    func statMountedVolumeIdentity(atFD fd: Int32) throws -> StubMountedVolumeIdentity
  }

  /// Decrypts Apple AEA restore images and verifies Stage 1 / firmware ranges.
  /// Defaults to `InProcessRestoreImageDecryptor`, which links
  /// `RestoreImageCore` directly into `OmarchyAppleInstallerTrustCore` (no
  /// `omarchy-restore-image` helper executable spawn; `RestoreImageCore` still
  /// invokes Apple's `/usr/bin/aea` and `/usr/bin/hdiutil` under its lease).
  public protocol StubImageDecrypting: Sendable {
    func decryptAEAImage(input: URL, expectedSHA256: String, output: URL) async throws
    func extractFirmwareRanges(
      recipePath: URL,
      expectedSHA256: String,
      outputDirectory: URL
    ) async throws
    func verifyStage1(input: URL, expectedSHA256: String, expectedSizeBytes: Int) throws
  }

  /// Read-only view over an opened IPSW or OTA ZIP archive.
  public protocol StubIPSWArchive: Sendable {
    var isOTA: Bool { get }
    var archiveSizeBytes: UInt64? { get }
    func listEntryPaths() throws -> [String]
    func entryInfo(at path: String) throws -> StubIPSWEntryInfo?
    func readEntry(at path: String) throws -> Data
    func streamEntry(
      at path: String,
      chunkSize: Int,
      consumer: (Data) throws -> Void
    ) throws
  }

  extension StubIPSWArchive {
    public var archiveSizeBytes: UInt64? { nil }
  }

  /// Validates and opens an IPSW/OTA archive from either Apple's CDN or a
  /// pinned, private local file.
  public protocol StubIPSWFetching: Sendable {
    func openArchive(source: StubIPSWSource, stagingDirectory: URL) throws -> any StubIPSWArchive
    func openArchive(
      source: StubIPSWSource,
      stagingDirectory: URL,
      expectedPin: FirmwarePin?
    ) throws -> any StubIPSWArchive
  }

  extension StubIPSWFetching {
    public func openArchive(
      source: StubIPSWSource,
      stagingDirectory: URL,
      expectedPin: FirmwarePin?
    ) throws -> any StubIPSWArchive {
      let archive = try openArchive(source: source, stagingDirectory: stagingDirectory)
      if let expectedPin, let actualSize = archive.archiveSizeBytes,
        actualSize != expectedPin.sourceBytes
      {
        throw AppleStubBuilderError.pinnedSourceMismatch(
          build: expectedPin.build,
          detail: "expected \(expectedPin.sourceBytes) bytes, got \(actualSize)"
        )
      }
      return archive
    }
  }

  // MARK: - Default Live Implementations

  /// Live `/usr/sbin/diskutil` command runner backed by `BoundedProcessRunner`.
  public struct LiveStubDiskCommandRunner: StubDiskCommandRunning {
    public init() {}

    public func runDiskutilPlist(_ arguments: [String]) throws -> Data {
      do {
        return try BoundedProcessRunner.run(
          executable: "/usr/sbin/diskutil",
          arguments: arguments,
          timeout: 120
        )
      } catch {
        throw AppleStubBuilderError.diskutilFailed(
          command: "diskutil \(arguments.joined(separator: " "))",
          detail: String(describing: error)
        )
      }
    }

    @discardableResult
    public func runDiskutilAction(_ arguments: [String]) throws -> String {
      let result = try Self.runMergedOutput(
        executable: "/usr/sbin/diskutil",
        arguments: arguments,
        timeout: 300,
        outputLimit: 256 * 1_024
      )
      if result.exitStatus == 0 {
        return result.combinedOutput
      }
      if arguments.prefix(2) == ["apfs", "addVolume"],
        result.combinedOutput.contains("Mounting APFS Volume")
      {
        // Upstream `.28/diskutil.py:204-214`: diskutil addVolume can exit
        // non-zero spuriously while mounting even though volume creation
        // succeeded. Callers always reconcile live APFS volumes afterwards.
        return result.combinedOutput
      }
      let summary =
        result.combinedOutput
        .split(whereSeparator: \.isNewline)
        .map { $0.trimmingCharacters(in: .whitespaces) }
        .last { !$0.isEmpty }
        .map { String($0.prefix(300)) }
        ?? "exit status \(result.exitStatus)"
      throw AppleStubBuilderError.diskutilFailed(
        command: "diskutil \(arguments.joined(separator: " "))",
        detail: "status \(result.exitStatus): \(summary)"
      )
    }

    /// Runs a command merging stdout and stderr into one bounded pipe so
    /// messages emitted on either stream (such as `diskutil apfs addVolume`'s
    /// `"Mounting APFS Volume"`) are reliably captured under a single shared
    /// deadline covering both process exit and pipe drain.
    static func runMergedOutput(
      executable: String,
      arguments: [String],
      timeout: TimeInterval,
      outputLimit: Int
    ) throws -> (exitStatus: Int32, combinedOutput: String) {
      let clampedTimeout = max(0.01, timeout)
      let deadline = DispatchTime.now() + .nanoseconds(Int(clampedTimeout * 1_000_000_000))
      let process = Process()
      process.executableURL = URL(fileURLWithPath: executable)
      process.arguments = arguments
      process.environment = BoundedProcessRunner.defaultEnvironment
      let mergedPipe = Pipe()
      process.standardOutput = mergedPipe
      process.standardError = mergedPipe
      process.standardInput = FileHandle.nullDevice

      let collector = BoundedMergedPipeCollector(limit: max(0, outputLimit))
      do {
        try collector.start(reading: mergedPipe.fileHandleForReading)
      } catch {
        try? mergedPipe.fileHandleForReading.close()
        try? mergedPipe.fileHandleForWriting.close()
        throw AppleStubBuilderError.diskutilFailed(
          command: "\(executable) \(arguments.joined(separator: " "))",
          detail: "pipe setup failed: \(error.localizedDescription)"
        )
      }
      // Collector owns its duplicated non-blocking read descriptor.
      try? mergedPipe.fileHandleForReading.close()

      let exited = DispatchSemaphore(value: 0)
      process.terminationHandler = { _ in exited.signal() }
      do {
        try process.run()
      } catch {
        try? mergedPipe.fileHandleForWriting.close()
        collector.cancel()
        throw AppleStubBuilderError.diskutilFailed(
          command: "\(executable) \(arguments.joined(separator: " "))",
          detail: "launch failed: \(error.localizedDescription)"
        )
      }
      try? mergedPipe.fileHandleForWriting.close()

      if exited.wait(timeout: deadline) == .timedOut {
        let pid = process.processIdentifier
        process.terminate()
        var reaped = exited.wait(timeout: .now() + .milliseconds(500)) == .success
        if !reaped, pid > 0 {
          _ = Darwin.kill(pid, SIGKILL)
          reaped = exited.wait(timeout: .now() + .seconds(2)) == .success
        }
        collector.cancel()
        if reaped {
          process.waitUntilExit()
        } else {
          DispatchQueue.global(qos: .utility).async { process.waitUntilExit() }
        }
        throw AppleStubBuilderError.diskutilFailed(
          command: "\(executable) \(arguments.joined(separator: " "))",
          detail: "timed out after \(Int(clampedTimeout.rounded(.up)))s"
        )
      }
      process.waitUntilExit()
      let drainDeadline = min(deadline, DispatchTime.now() + .seconds(2))
      let captured = collector.finish(timeout: drainDeadline)
      let output = String(decoding: captured, as: UTF8.self)
      let status: Int32 = process.terminationReason == .exit ? process.terminationStatus : -1
      return (status, output)
    }
  }

  /// Non-blocking `DispatchSource` pipe reader modeled on
  /// `BoundedStandardErrorCollector`: retains at most `limit` bytes while
  /// continuing to drain excess output so chatty children never deadlock,
  /// and cancels cleanly at a caller-supplied deadline if a descendant holds
  /// the write end open.
  private final class BoundedMergedPipeCollector: @unchecked Sendable {
    private enum SetupError: Error {
      case descriptorUnavailable
    }

    private static let maximumBytesPerCallback = 64 * 1_024

    private let limit: Int
    private let lock = NSLock()
    private let queue = DispatchQueue(label: "com.omarchy.stub.merged-pipe-collector")
    private let drained = DispatchSemaphore(value: 0)
    private var source: DispatchSourceRead?
    private var data = Data()

    init(limit: Int) {
      self.limit = limit
    }

    deinit {
      source?.cancel()
    }

    func start(reading handle: FileHandle) throws {
      let descriptor = dup(handle.fileDescriptor)
      guard descriptor >= 0 else { throw SetupError.descriptorUnavailable }
      let flags = fcntl(descriptor, F_GETFL)
      guard fcntl(descriptor, F_SETFD, FD_CLOEXEC) == 0,
        flags >= 0,
        fcntl(descriptor, F_SETFL, flags | O_NONBLOCK) == 0
      else {
        while Darwin.close(descriptor) < 0 && errno == EINTR {}
        throw SetupError.descriptorUnavailable
      }
      let readSource = DispatchSource.makeReadSource(fileDescriptor: descriptor, queue: queue)
      readSource.setEventHandler { [weak self, weak readSource] in
        var chunk = [UInt8](repeating: 0, count: 16_384)
        var consumed = 0
        while consumed < Self.maximumBytesPerCallback, readSource?.isCancelled == false {
          let count = chunk.withUnsafeMutableBytes { raw in
            Darwin.read(descriptor, raw.baseAddress, raw.count)
          }
          if count > 0 {
            consumed += count
            self?.append(chunk, count: count)
          } else if count < 0 && errno == EINTR {
            continue
          } else if count < 0 && errno == EAGAIN {
            return
          } else {
            readSource?.cancel()
            return
          }
        }
      }
      readSource.setCancelHandler { [drained] in
        while Darwin.close(descriptor) < 0 && errno == EINTR {}
        drained.signal()
      }
      lock.withLock { self.source = readSource }
      readSource.resume()
    }

    func finish(timeout: DispatchTime) -> Data {
      if let active = lock.withLock({ self.source }) {
        if drained.wait(timeout: timeout) == .timedOut {
          active.cancel()
          drained.wait()
        }
        lock.withLock { self.source = nil }
      }
      return lock.withLock { data }
    }

    func cancel() {
      _ = finish(timeout: .now())
    }

    private func append(_ chunk: [UInt8], count: Int) {
      lock.withLock {
        let remaining = limit - data.count
        guard remaining > 0 else { return }
        data.append(contentsOf: chunk[0..<min(count, remaining)])
      }
    }
  }

  /// Live mount, `fsctl(APFSIOC_VOL_BOOTABLE)`, `chflags`, `FinderInfo`, and
  /// `hdiutil` controller backed by `OmarchyInstallerSystem` C shims.
  public struct LiveStubMountController: StubMountControlling {
    /// 32-byte `com.apple.FinderInfo` with `kHasCustomIcon` (`0x0400` at offset 8),
    /// matching `.28/stub.py:284-286`.
    public static let finderCustomIconInfo = Data([
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ])

    public init() {}

    public func setAPFSVolumeBootable(mountPath: URL, bootable: Bool) throws {
      var st = stat()
      guard lstat(mountPath.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR else {
        throw AppleStubBuilderError.mountControlFailed(
          operation: "fsctl(APFSIOC_VOL_BOOTABLE)",
          detail: "mountPath is missing, symlinked, or not a directory"
        )
      }
      guard omarchy_set_apfs_volume_bootable(mountPath.path, bootable ? 1 : 0) == 0 else {
        throw AppleStubBuilderError.mountControlFailed(
          operation: "fsctl(APFSIOC_VOL_BOOTABLE)",
          detail: "errno \(errno)"
        )
      }
    }

    public func isAPFSVolumeBootable(mountPath: URL) throws -> Bool {
      var st = stat()
      guard lstat(mountPath.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR else {
        throw AppleStubBuilderError.mountControlFailed(
          operation: "fsctl(APFSIOC_VOL_BOOTABLE, query)",
          detail: "mountPath is missing, symlinked, or not a directory"
        )
      }
      var flag: Int32 = 0
      guard omarchy_get_apfs_volume_bootable(mountPath.path, &flag) == 0 else {
        throw AppleStubBuilderError.mountControlFailed(
          operation: "fsctl(APFSIOC_VOL_BOOTABLE, query)",
          detail: "errno \(errno)"
        )
      }
      return flag == 1
    }

    public func setImmutableFlag(at url: URL, immutable: Bool) throws {
      let status: Int32 =
        if immutable {
          omarchy_update_flags(url.path, OMARCHY_SF_IMMUTABLE, 0)
        } else {
          omarchy_update_flags(url.path, 0, OMARCHY_SF_IMMUTABLE)
        }
      guard status == 0 else {
        throw AppleStubBuilderError.mountControlFailed(
          operation: immutable ? "chflags(schg)" : "chflags(noschg)",
          detail: "errno \(errno)"
        )
      }
    }

    public func setFinderCustomIconFlag(at directoryURL: URL) throws {
      let fd = Darwin.open(
        directoryURL.path,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard fd >= 0 else {
        throw AppleStubBuilderError.mountControlFailed(
          operation: "open(FinderInfo)",
          detail: "errno \(errno)"
        )
      }
      defer { while Darwin.close(fd) < 0 && errno == EINTR {} }

      let status: Int32 = Self.finderCustomIconInfo.withUnsafeBytes { raw in
        omarchy_fsetxattr(fd, "com.apple.FinderInfo", raw.baseAddress, raw.count, 0, 0)
      }
      guard status == 0 else {
        throw AppleStubBuilderError.mountControlFailed(
          operation: "fsetxattr(com.apple.FinderInfo)",
          detail: "errno \(errno)"
        )
      }
    }

    public func attachDiskImage(
      imageURL: URL,
      mountPoint: URL,
      readOnly: Bool
    ) throws -> StubAttachedDiskImage {
      // Omit `-quiet` (which suppresses stdout per hdiutil(1)) and request
      // structured `-plist` output so `system-entities` yields the exact
      // attached `dev-entry` for diagnostics and post-attach verification.
      var args = ["attach", "-plist"]
      if readOnly {
        args.append("-readonly")
      }
      args.append(contentsOf: ["-mountpoint", mountPoint.path, imageURL.path])
      do {
        let output = try BoundedProcessRunner.run(
          executable: "/usr/bin/hdiutil",
          arguments: args,
          timeout: 300
        )
        let deviceNode = Self.parseAttachedDeviceNode(
          fromPlistData: output,
          expectedMountPoint: mountPoint
        )
        return StubAttachedDiskImage(mountPoint: mountPoint, deviceNode: deviceNode)
      } catch {
        throw AppleStubBuilderError.ramdiskOperationFailed(
          "hdiutil attach failed: \(error)"
        )
      }
    }

    public func detachDiskImage(mountPoint: URL, force: Bool) throws {
      var args = ["detach", "-quiet"]
      if force {
        args.append("-force")
      }
      args.append(mountPoint.path)
      do {
        _ = try BoundedProcessRunner.run(
          executable: "/usr/bin/hdiutil",
          arguments: args,
          timeout: 120
        )
      } catch {
        throw AppleStubBuilderError.ramdiskOperationFailed(
          "hdiutil detach failed: \(error)"
        )
      }
    }

    public func statDeviceIdentity(at url: URL) throws -> StubPathDeviceIdentity? {
      var info = stat()
      if lstat(url.path, &info) != 0 {
        if errno == ENOENT {
          return nil
        }
        throw AppleStubBuilderError.ramdiskOperationFailed(
          "lstat failed for \(url.path): errno \(errno)"
        )
      }
      let mode = info.st_mode & S_IFMT
      return StubPathDeviceIdentity(
        deviceID: UInt64(bitPattern: Int64(info.st_dev)),
        isDirectory: mode == S_IFDIR,
        isSymbolicLink: mode == S_IFLNK
      )
    }

    public func statMountedVolumeIdentity(atFD fd: Int32) throws -> StubMountedVolumeIdentity {
      var fs = statfs()
      guard fstatfs(fd, &fs) == 0 else {
        throw AppleStubBuilderError.mountControlFailed(
          operation: "fstatfs",
          detail: "errno \(errno)"
        )
      }
      let mountedFrom = withUnsafePointer(to: &fs.f_mntfromname) { ptr in
        ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXPATHLEN)) { String(cString: $0) }
      }
      let mountedOn = withUnsafePointer(to: &fs.f_mntonname) { ptr in
        ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXPATHLEN)) { String(cString: $0) }
      }
      let isReadOnly = (UInt32(fs.f_flags) & UInt32(MNT_RDONLY)) != 0
      return StubMountedVolumeIdentity(
        mountedFromDevice: mountedFrom,
        mountPoint: mountedOn,
        isReadOnly: isReadOnly
      )
    }

    /// Parses `hdiutil attach -plist` output (`system-entities`), preferring
    /// the exact `dev-entry` whose `mount-point` matches `expectedMountPoint`
    /// and falling back to the attached whole-disk/partition `dev-entry` so
    /// diagnostics preserve device identity even on unexpected mount targets.
    static func parseAttachedDeviceNode(
      fromPlistData plistData: Data,
      expectedMountPoint: URL
    ) -> String? {
      guard
        let root = try? PropertyListSerialization.propertyList(
          from: plistData,
          options: [],
          format: nil
        ) as? [String: Any],
        let entities = root["system-entities"] as? [[String: Any]]
      else {
        return nil
      }

      func canonicalDevEntry(_ raw: Any?) -> String? {
        guard let value = raw as? String else { return nil }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard
          trimmed.range(
            of: #"^/dev/disk[0-9]+(?:s[0-9]+)*$"#,
            options: .regularExpression
          ) != nil
        else {
          return nil
        }
        return trimmed
      }

      let expectedPaths: Set<String> = [
        expectedMountPoint.standardizedFileURL.path,
        expectedMountPoint.resolvingSymlinksInPath().standardizedFileURL.path,
      ]

      var firstMountedDev: String?
      var firstAnyDev: String?
      for entity in entities {
        guard let dev = canonicalDevEntry(entity["dev-entry"]) else { continue }
        if firstAnyDev == nil {
          firstAnyDev = dev
        }
        if let rawMP = entity["mount-point"] as? String, !rawMP.isEmpty {
          if firstMountedDev == nil {
            firstMountedDev = dev
          }
          let mpURL = URL(fileURLWithPath: rawMP, isDirectory: true)
          let candidatePaths: Set<String> = [
            mpURL.standardizedFileURL.path,
            mpURL.resolvingSymlinksInPath().standardizedFileURL.path,
          ]
          if !expectedPaths.isDisjoint(with: candidatePaths) {
            return dev
          }
        }
      }
      return firstMountedDev ?? firstAnyDev
    }
  }

  /// Direct in-process `RestoreImageCore` bridge — links `RestoreImageCore`
  /// into `OmarchyAppleInstallerTrustCore` so callers no longer spawn the
  /// standalone `omarchy-restore-image` helper executable, while preserving
  /// `RestoreImageCore`'s `1800s`/`240s` deadlines (note `decodeImage` still
  /// invokes Apple's `/usr/bin/aea` and `/usr/bin/hdiutil` under its lease).
  public struct InProcessRestoreImageDecryptor: StubImageDecrypting {
    public static let decodeImageDeadlineSeconds = 1800
    public static let firmwareRangesDeadlineSeconds = 240

    public init() {}

    public func decryptAEAImage(input: URL, expectedSHA256: String, output: URL) async throws {
      do {
        try await RestoreImageCore.withDeadline(seconds: Self.decodeImageDeadlineSeconds) {
          try await RestoreImageCore.decodeImage(input, digest: expectedSHA256, output: output)
        }
      } catch is CancellationError {
        try Task.checkCancellation()
        throw AppleStubBuilderError.aeaDecryptionFailed(
          "restore-image decryption timed out after \(Self.decodeImageDeadlineSeconds)s"
        )
      } catch let failure as RestoreFailure {
        try Task.checkCancellation()
        throw AppleStubBuilderError.aeaDecryptionFailed(failure.message)
      } catch {
        try Task.checkCancellation()
        throw AppleStubBuilderError.aeaDecryptionFailed(error.localizedDescription)
      }
    }

    public func extractFirmwareRanges(
      recipePath: URL,
      expectedSHA256: String,
      outputDirectory: URL
    ) async throws {
      do {
        try await RestoreImageCore.withDeadline(seconds: Self.firmwareRangesDeadlineSeconds) {
          try await RestoreImageCore.extractFirmwareRanges(
            recipePath,
            digest: expectedSHA256,
            output: outputDirectory
          )
        }
      } catch is CancellationError {
        try Task.checkCancellation()
        throw AppleStubBuilderError.aeaDecryptionFailed(
          "restore-image range extraction timed out after \(Self.firmwareRangesDeadlineSeconds)s"
        )
      } catch let failure as RestoreFailure {
        try Task.checkCancellation()
        throw AppleStubBuilderError.aeaDecryptionFailed(failure.message)
      } catch {
        try Task.checkCancellation()
        throw AppleStubBuilderError.aeaDecryptionFailed(error.localizedDescription)
      }
    }

    public func verifyStage1(input: URL, expectedSHA256: String, expectedSizeBytes: Int) throws {
      do {
        try RestoreImageCore.verifyStage1(
          input,
          digest: expectedSHA256,
          size: String(expectedSizeBytes)
        )
      } catch is CancellationError {
        try Task.checkCancellation()
        throw AppleStubBuilderError.aeaDecryptionFailed("restore-image verification cancelled")
      } catch let failure as RestoreFailure {
        try Task.checkCancellation()
        throw AppleStubBuilderError.aeaDecryptionFailed(failure.message)
      } catch {
        try Task.checkCancellation()
        throw AppleStubBuilderError.aeaDecryptionFailed(error.localizedDescription)
      }
    }
  }

  // MARK: - Apple CDN URL Validation & IPSW Fetcher

  /// Strictly enforces the Apple CDN HTTPS allowlist (`updates.cdn-apple.com`)
  /// matching `CompiledHardwareCapabilityCeiling.allowedIPSWHosts`.
  public enum StubIPSWURLValidator {
    public static let maxURLLength = 2048

    public static func validateRemoteURL(_ url: URL) throws {
      let raw = url.absoluteString
      guard !raw.isEmpty,
        raw.utf8.count <= maxURLLength,
        !raw.contains("?"),
        !raw.contains("#"),
        !raw.contains("%"),
        raw.utf8.allSatisfy({ $0 > 0x20 && $0 != 0x7F })
      else {
        throw AppleStubBuilderError.disallowedIPSWURL(
          "IPSW URL contains forbidden characters, query, fragment, or percent encoding"
        )
      }
      guard url.scheme == "https",
        let host = url.host?.lowercased(),
        CompiledHardwareCapabilityCeiling.allowedIPSWHosts.contains(host),
        url.port == nil,
        url.user == nil,
        url.password == nil,
        url.query == nil,
        url.fragment == nil
      else {
        throw AppleStubBuilderError.disallowedIPSWURL(
          "IPSW URL must target https://updates.cdn-apple.com without credentials or custom port"
        )
      }
      let components = url.path.split(separator: "/", omittingEmptySubsequences: false)
      guard !url.path.isEmpty,
        !components.contains("."),
        !components.contains("..")
      else {
        throw AppleStubBuilderError.disallowedIPSWURL("IPSW URL path contains traversal")
      }
      let lowerPath = url.path.lowercased()
      if lowerPath.hasSuffix(".ipsw") {
        guard CompiledHardwareCapabilityCeiling.isAllowedIPSWURL(url) else {
          throw AppleStubBuilderError.disallowedIPSWURL(
            "IPSW URL rejected by CompiledHardwareCapabilityCeiling"
          )
        }
        return
      }
      guard lowerPath.hasSuffix(".zip") else {
        throw AppleStubBuilderError.disallowedIPSWURL(
          "IPSW URL must end with .ipsw or .zip"
        )
      }
    }
  }

  /// Default IPSW fetcher supporting pinned private local ZIP/IPSW files and
  /// allowlisted Apple CDN HTTP Range-backed ZIP archives.
  public struct LiveStubIPSWFetcher: StubIPSWFetching {
    public init() {}

    public func openArchive(
      source: StubIPSWSource,
      stagingDirectory: URL
    ) throws -> any StubIPSWArchive {
      try openArchive(source: source, stagingDirectory: stagingDirectory, expectedPin: nil)
    }

    public func openArchive(
      source: StubIPSWSource,
      stagingDirectory: URL,
      expectedPin: FirmwarePin?
    ) throws -> any StubIPSWArchive {
      if let expectedPin, !expectedPin.isValid(for: source.url) {
        throw AppleStubBuilderError.pinnedSourceMismatch(
          build: expectedPin.build,
          detail: "source URL does not match pinned build \(expectedPin.build)"
        )
      }
      switch source {
      case .remoteHTTPS(_, let url):
        try StubIPSWURLValidator.validateRemoteURL(url)
        return try AppleCDNRangeIPSWArchive(
          url: url,
          isOTA: source.isOTA,
          expectedPin: expectedPin
        )
      case .localPinned(_, let url, let expectedSHA256):
        let stagedURL = try Self.stageVerifiedLocalIPSW(
          sourceURL: url,
          expectedSHA256: expectedSHA256,
          stagingDirectory: stagingDirectory
        )
        let archive = try LocalZIPStubIPSWArchive(fileURL: stagedURL, isOTA: source.isOTA)
        if let expectedPin, let actualSize = archive.archiveSizeBytes,
          actualSize != expectedPin.sourceBytes
        {
          throw AppleStubBuilderError.pinnedSourceMismatch(
            build: expectedPin.build,
            detail: "expected \(expectedPin.sourceBytes) bytes, got \(actualSize)"
          )
        }
        return archive
      }
    }

    /// Verifies private ownership/permissions (`0700` parent, `0400`/`0600`
    /// regular file, no non-system symlink ancestors) and streams a verified
    /// copy from a single open FD into `stagingDirectory` to eliminate TOCTOU.
    public static func stageVerifiedLocalIPSW(
      sourceURL: URL,
      expectedSHA256: SHA256Digest,
      stagingDirectory: URL
    ) throws -> URL {
      let rawPath = sourceURL.path
      guard sourceURL.isFileURL,
        rawPath.hasPrefix("/"),
        !rawPath.contains("\0"),
        !rawPath.contains("\\"),
        rawPath.utf8.allSatisfy({ $0 >= 0x20 && $0 != 0x7F })
      else {
        throw AppleStubBuilderError.unsafeLocalIPSW("local IPSW path is invalid")
      }
      let components = rawPath.split(separator: "/")
      guard !components.contains("..") else {
        throw AppleStubBuilderError.unsafeLocalIPSW("local IPSW path contains traversal")
      }
      try StubFilesystemGuard.rejectNonSystemSymlinkAncestors(
        of: sourceURL,
        leafMustExist: true
      )

      let parentURL = sourceURL.deletingLastPathComponent()
      let fileName = sourceURL.lastPathComponent
      let parentFD = try StubFilesystemGuard.openDirectoryFD(
        at: parentURL,
        requirePrivate0700: true
      )
      defer { StubFilesystemGuard.closeFD(parentFD) }

      let srcFD = try StubFilesystemGuard.openRegularReadOnlyAt(
        parentFD: parentFD,
        name: fileName
      )
      defer { StubFilesystemGuard.closeFD(srcFD) }

      var srcStat = stat()
      guard fstat(srcFD, &srcStat) == 0 else {
        throw AppleStubBuilderError.unsafeLocalIPSW("cannot stat local IPSW (errno \(errno))")
      }
      let mode = srcStat.st_mode & 0o7777
      guard srcStat.st_uid == geteuid(), mode == 0o400 || mode == 0o600 else {
        throw AppleStubBuilderError.unsafeLocalIPSW(
          "local IPSW must be owned by current user with 0400 or 0600 permissions"
        )
      }

      let stageDirFD = try StubFilesystemGuard.openDirectoryFD(
        at: stagingDirectory,
        requirePrivate0700: true
      )
      defer { StubFilesystemGuard.closeFD(stageDirFD) }

      let suffix = fileName.lowercased().hasSuffix(".ipsw") ? ".ipsw" : ".zip"
      let stagedName = ".omarchy-ipsw-\(UUID().uuidString.lowercased())\(suffix)"
      let dstFD = openat(
        stageDirFD,
        stagedName,
        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
        0o600
      )
      guard dstFD >= 0 else {
        throw AppleStubBuilderError.ioFailed(
          operation: "openat(staged_ipsw)",
          detail: "errno \(errno)"
        )
      }
      var dstClosed = false
      var keepStaged = false
      defer {
        if !dstClosed { StubFilesystemGuard.closeFD(dstFD) }
        if !keepStaged { _ = unlinkat(stageDirFD, stagedName, 0) }
      }

      var hasher = CryptoKit.SHA256()
      var buffer = [UInt8](repeating: 0, count: 1_048_576)
      while true {
        let count: Int = buffer.withUnsafeMutableBytes { raw in
          while true {
            let n = Darwin.read(srcFD, raw.baseAddress, raw.count)
            if n < 0, errno == EINTR { continue }
            return n
          }
        }
        if count < 0 {
          throw AppleStubBuilderError.ioFailed(
            operation: "read(local_ipsw)",
            detail: "errno \(errno)"
          )
        }
        if count == 0 { break }
        let chunk = Data(buffer[0..<count])
        hasher.update(data: chunk)
        try StubFilesystemGuard.writeAll(fd: dstFD, data: chunk, operation: "write(staged_ipsw)")
      }
      try StubFilesystemGuard.fsyncFD(dstFD, operation: "fsync(staged_ipsw)")
      guard fchmod(dstFD, 0o600) == 0 else {
        throw AppleStubBuilderError.ioFailed(
          operation: "fchmod(staged_ipsw)",
          detail: "errno \(errno)"
        )
      }
      StubFilesystemGuard.closeFD(dstFD)
      dstClosed = true

      let actual = SHA256Digest(rawValue: SHA256Digest.prefixedHex(hasher.finalize()))!
      guard actual == expectedSHA256 else {
        throw AppleStubBuilderError.ipswDigestMismatch(
          expected: expectedSHA256.hexadecimal,
          actual: actual.hexadecimal
        )
      }
      try StubFilesystemGuard.fsyncFD(stageDirFD, operation: "fsync(staging_dir)")
      keepStaged = true
      return stagingDirectory.appendingPathComponent(stagedName, isDirectory: false)
    }
  }

  // MARK: - Pure Swift ZIP64 Reader (Local File & Apple CDN Range)

  /// Pure Swift ZIP/ZIP64 reader supporting `STORE` (0) and `DEFLATE` (8) with
  /// CRC32 verification and strict path safety.
  public final class LocalZIPStubIPSWArchive: StubIPSWArchive, @unchecked Sendable {
    private struct CentralDirectoryEntry {
      let info: StubIPSWEntryInfo
      let compressionMethod: UInt16
      let compressedSize: UInt64
      let localHeaderOffset: UInt64
    }

    public let isOTA: Bool
    private let fileURL: URL
    private let totalSize: UInt64
    public var archiveSizeBytes: UInt64? { totalSize }
    private let entries: [String: CentralDirectoryEntry]
    private let orderedPaths: [String]

    public init(fileURL: URL, isOTA: Bool) throws {
      self.fileURL = fileURL
      self.isOTA = isOTA

      let fd = Darwin.open(fileURL.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
      guard fd >= 0 else {
        throw AppleStubBuilderError.ipswArchiveError(
          "cannot open local IPSW archive (errno \(errno))"
        )
      }
      defer { StubFilesystemGuard.closeFD(fd) }

      var st = stat()
      guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_size >= 22 else {
        throw AppleStubBuilderError.ipswArchiveError("local IPSW is not a valid ZIP file")
      }
      let fileSize = UInt64(st.st_size)
      self.totalSize = fileSize

      let parsed = try ZIPCentralDirectoryParser.parse(totalSize: fileSize) { offset, length in
        try Self.preadExact(fd: fd, offset: offset, length: length)
      }
      var map = [String: CentralDirectoryEntry]()
      var ordered = [String]()
      for record in parsed {
        let entry = CentralDirectoryEntry(
          info: record.info,
          compressionMethod: record.compressionMethod,
          compressedSize: record.compressedSize,
          localHeaderOffset: record.localHeaderOffset
        )
        map[record.info.path] = entry
        ordered.append(record.info.path)
      }
      self.entries = map
      self.orderedPaths = ordered
    }

    public func listEntryPaths() throws -> [String] {
      orderedPaths
    }

    public func entryInfo(at path: String) throws -> StubIPSWEntryInfo? {
      entries[path]?.info
    }

    public func readEntry(at path: String) throws -> Data {
      guard let entry = entries[path] else {
        throw AppleStubBuilderError.ipswArchiveError("ZIP member not found: \(path)")
      }
      guard entry.info.uncompressedSize <= 256 * 1_024 * 1_024 else {
        throw AppleStubBuilderError.ipswArchiveError(
          "ZIP member \(path) exceeds in-memory read limit; use streamEntry"
        )
      }
      var collected = Data()
      collected.reserveCapacity(Int(entry.info.uncompressedSize))
      try streamEntry(at: path, chunkSize: 65_536) { chunk in
        collected.append(chunk)
      }
      return collected
    }

    public func streamEntry(
      at path: String,
      chunkSize: Int,
      consumer: (Data) throws -> Void
    ) throws {
      guard let entry = entries[path] else {
        throw AppleStubBuilderError.ipswArchiveError("ZIP member not found: \(path)")
      }
      let fd = Darwin.open(fileURL.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
      guard fd >= 0 else {
        throw AppleStubBuilderError.ipswArchiveError(
          "cannot reopen local IPSW archive (errno \(errno))"
        )
      }
      defer { StubFilesystemGuard.closeFD(fd) }

      try ZIPCentralDirectoryParser.streamMember(
        totalSize: totalSize,
        localHeaderOffset: entry.localHeaderOffset,
        compressionMethod: entry.compressionMethod,
        compressedSize: entry.compressedSize,
        uncompressedSize: entry.info.uncompressedSize,
        expectedCRC32: entry.info.crc32,
        chunkSize: max(chunkSize, 4096),
        readRange: { offset, length in
          try Self.preadExact(fd: fd, offset: offset, length: length)
        },
        consumer: consumer
      )
    }

    private static func preadExact(fd: Int32, offset: UInt64, length: Int) throws -> Data {
      guard length >= 0 else {
        throw AppleStubBuilderError.ipswArchiveError("negative ZIP read length")
      }
      if length == 0 { return Data() }
      let (endOffset, endOverflow) = offset.addingReportingOverflow(UInt64(length))
      guard !endOverflow, off_t(exactly: endOffset) != nil else {
        throw AppleStubBuilderError.ipswArchiveError("ZIP read offset exceeds off_t bounds")
      }
      var buffer = Data(count: length)
      var total = 0
      while total < length {
        let (posU64, posOverflow) = offset.addingReportingOverflow(UInt64(total))
        guard !posOverflow, let currentOffset = off_t(exactly: posU64) else {
          throw AppleStubBuilderError.ipswArchiveError("ZIP read offset overflow")
        }
        let n: Int = buffer.withUnsafeMutableBytes { raw in
          while true {
            let result = Darwin.pread(
              fd,
              raw.baseAddress!.advanced(by: total),
              length - total,
              currentOffset
            )
            if result < 0, errno == EINTR { continue }
            return result
          }
        }
        if n < 0 {
          throw AppleStubBuilderError.ipswArchiveError("pread failed (errno \(errno))")
        }
        if n == 0 {
          throw AppleStubBuilderError.ipswArchiveError("unexpected EOF reading ZIP archive")
        }
        total += n
      }
      return buffer
    }
  }

  /// HTTP Range-backed ZIP64 reader strictly confined to Apple's CDN HTTPS
  /// allowlist (`updates.cdn-apple.com`) on both initial requests and redirects.
  public final class AppleCDNRangeIPSWArchive: StubIPSWArchive, @unchecked Sendable {
    private final class AllowlistedRedirectDelegate: NSObject, URLSessionTaskDelegate,
      @unchecked Sendable
    {
      private let lock = NSLock()
      private var redirectsByTaskID: [Int: Int] = [:]

      func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping @Sendable (URLRequest?) -> Void
      ) {
        guard let url = request.url else {
          completionHandler(nil)
          return
        }
        let allowed: Bool = lock.withLock {
          let current = redirectsByTaskID[task.taskIdentifier] ?? 0
          guard current < 8 else { return false }
          guard (try? StubIPSWURLValidator.validateRemoteURL(url)) != nil else {
            return false
          }
          redirectsByTaskID[task.taskIdentifier] = current + 1
          return true
        }
        completionHandler(allowed ? request : nil)
      }

      func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        didCompleteWithError error: (any Error)?
      ) {
        lock.withLock {
          _ = redirectsByTaskID.removeValue(forKey: task.taskIdentifier)
        }
      }
    }

    public static let maxInMemoryReadBytes: UInt64 = 256 * 1_024 * 1_024
    /// Matches the legacy Python `urlcache.py` budget (~55 s of backoff across
    /// 10 attempts per range) so brief Wi-Fi/DNS drops do not abort Stage 1.
    public static let defaultMaxAttempts = 10
    /// Total retry cap across the whole download (HEAD, ZIP central directory,
    /// and all streamed ranges). At 1 MiB per range, a 1–1.5 GiB Stage 1
    /// download needs ~1,024–1,536 ranges; 200 total retries lets a slow,
    /// flaky but progressing home connection absorb ~13–20% single-retry range
    /// drops (or ~20–40 recovered multi-retry dropouts) while still capping
    /// fast alternating good/bad ranges at ~100 s of minimum backoff.
    public static let defaultMaxTotalRetries = 200
    /// Wall-clock retry time allowed for one unrecovered failure stretch
    /// (failed attempt duration plus backoff waits): 3 minutes. Resets after
    /// `defaultResetSuccessThreshold` consecutive clean (first-attempt)
    /// successes, and every fresh failure stretch gets at least one retry even
    /// after a single long (e.g. 300 s) timeout.
    public static let defaultMaxRetryStreakDurationNanoseconds: UInt64 = 180_000_000_000
    /// Consecutive clean (first-attempt, zero-retry) requests required to
    /// treat a failure stretch as recovered and reset the stretch time budget.
    public static let defaultResetSuccessThreshold = 4
    static let retryDelaysNanoseconds: [UInt64] = [
      500_000_000,
      1_000_000_000,
      2_000_000_000,
      4_000_000_000,
      6_000_000_000,
      8_000_000_000,
      10_000_000_000,
      12_000_000_000,
      12_000_000_000,
    ]
    /// Transient transport/DNS failures on already-allowlisted Apple CDN hosts.
    /// Disallowed hosts are rejected before network I/O and on every redirect
    /// by `StubIPSWURLValidator.validateRemoteURL`, so they are never retried.
    private static let retryableURLErrorCodes: Set<URLError.Code> = [
      .timedOut,
      .networkConnectionLost,
      .cannotConnectToHost,
      .cannotFindHost,
      .dnsLookupFailed,
      .notConnectedToInternet,
      .resourceUnavailable,
    ]

    private enum ResponseRetryDisposition {
      case accept
      case retry
      case failImmediately
    }

    final class DownloadRetryBudget: @unchecked Sendable {
      private let lock = NSLock()
      let maxTotalRetries: Int
      let maxRetryStreakDurationNanoseconds: UInt64
      let resetSuccessThreshold: Int
      private let nowNanoseconds: @Sendable () -> UInt64
      private var totalRetries = 0
      private var totalRetryDurationNanoseconds: UInt64 = 0
      private var streakRetries = 0
      private var streakRetryDurationNanoseconds: UInt64 = 0
      private var consecutiveCleanSuccesses = 0

      init(
        maxTotalRetries: Int,
        maxRetryStreakDurationNanoseconds: UInt64,
        resetSuccessThreshold: Int = AppleCDNRangeIPSWArchive.defaultResetSuccessThreshold,
        nowNanoseconds: @escaping @Sendable () -> UInt64
      ) {
        self.maxTotalRetries = max(0, maxTotalRetries)
        self.maxRetryStreakDurationNanoseconds = maxRetryStreakDurationNanoseconds
        self.resetSuccessThreshold = max(1, resetSuccessThreshold)
        self.nowNanoseconds = nowNanoseconds
      }

      func currentNanoseconds() -> UInt64 {
        nowNanoseconds()
      }

      /// Records a completed request. A run of `resetSuccessThreshold`
      /// consecutive clean (first-attempt) successes marks any earlier failure
      /// stretch as recovered and resets the stretch time and retry counters.
      func recordSuccess(hadRetries: Bool) {
        lock.withLock {
          if hadRetries {
            consecutiveCleanSuccesses = 0
            return
          }
          consecutiveCleanSuccesses += 1
          if consecutiveCleanSuccesses >= resetSuccessThreshold {
            streakRetries = 0
            streakRetryDurationNanoseconds = 0
          }
        }
      }

      /// Charges one retry (failed attempt elapsed time + planned wait) against
      /// the whole-download retry count cap and the current failure-stretch time
      /// cap. Every fresh failure stretch gets at least one retry (when
      /// `totalRetries < maxTotalRetries`) even if a single failed attempt
      /// exceeded `maxRetryStreakDurationNanoseconds`. Throws an honest
      /// `ipswArchiveError` before sleeping if either cap would be exceeded.
      func consumeRetry(
        failedAttemptStartNanoseconds: UInt64,
        plannedDelayNanoseconds: UInt64,
        lastError: String
      ) throws {
        let now = nowNanoseconds()
        let attemptElapsed =
          now >= failedAttemptStartNanoseconds ? now - failedAttemptStartNanoseconds : 0
        try lock.withLock {
          consecutiveCleanSuccesses = 0
          let (actualTotalDuration, totalElapsedOverflow) =
            totalRetryDurationNanoseconds.addingReportingOverflow(attemptElapsed)
          let (actualStreakDuration, streakElapsedOverflow) =
            streakRetryDurationNanoseconds.addingReportingOverflow(attemptElapsed)
          let actualTotal = totalElapsedOverflow ? UInt64.max : actualTotalDuration
          let actualStreak = streakElapsedOverflow ? UInt64.max : actualStreakDuration

          if totalRetries >= maxTotalRetries {
            let totalSeconds = Self.wholeSeconds(actualTotal)
            let retryWord = totalRetries == 1 ? "retry" : "retries"
            throw AppleStubBuilderError.ipswArchiveError(
              "Apple CDN download stopped after \(totalRetries) \(retryWord) "
                + "(\(totalSeconds) s spent on failed attempts and backoff, "
                + "limit \(maxTotalRetries) retries across the download); "
                + "last error: \(lastError); check your network connection and try again"
            )
          }

          let (projectedStreakDuration, streakDelayOverflow) =
            actualStreak.addingReportingOverflow(plannedDelayNanoseconds)
          let streakExceeded =
            streakElapsedOverflow || streakDelayOverflow
            || projectedStreakDuration > maxRetryStreakDurationNanoseconds
          if streakRetries >= 1 && streakExceeded {
            let streakSeconds = Self.wholeSeconds(actualStreak)
            let limitSeconds = Self.wholeSeconds(maxRetryStreakDurationNanoseconds)
            let retryWord = streakRetries == 1 ? "retry" : "retries"
            throw AppleStubBuilderError.ipswArchiveError(
              "Apple CDN download stopped after \(streakRetries) \(retryWord) "
                + "in the current failure stretch (\(streakSeconds) s spent on failed attempts "
                + "and backoff, limit \(limitSeconds) s; \(totalRetries) total across the "
                + "download); last error: \(lastError); check your network connection and try again"
            )
          }

          totalRetries += 1
          totalRetryDurationNanoseconds = actualTotal
          streakRetries += 1
          streakRetryDurationNanoseconds = actualStreak
        }
      }

      /// Charges the actual elapsed sleep duration after `retrySleep` returns,
      /// keeping streak and total retry duration accurate under sleep overruns.
      func recordSleepElapsed(since sleepStartNanoseconds: UInt64) {
        let now = nowNanoseconds()
        let sleepElapsed = now >= sleepStartNanoseconds ? now - sleepStartNanoseconds : 0
        lock.withLock {
          let (nextTotal, totalOverflow) =
            totalRetryDurationNanoseconds.addingReportingOverflow(sleepElapsed)
          totalRetryDurationNanoseconds = totalOverflow ? UInt64.max : nextTotal
          let (nextStreak, streakOverflow) =
            streakRetryDurationNanoseconds.addingReportingOverflow(sleepElapsed)
          streakRetryDurationNanoseconds = streakOverflow ? UInt64.max : nextStreak
        }
      }

      /// Builds an error reporting per-request retry count, total retry count,
      /// elapsed retry duration, and per-request attempt cap when `maxAttempts`
      /// is exhausted.
      func exhaustedAttemptsError(
        attempts: Int,
        failedAttemptStartNanoseconds: UInt64,
        lastError: String
      ) -> AppleStubBuilderError {
        let now = nowNanoseconds()
        let attemptElapsed =
          now >= failedAttemptStartNanoseconds ? now - failedAttemptStartNanoseconds : 0
        let (totalRetriesCount, totalSeconds) = lock.withLock { () -> (Int, UInt64) in
          let (actualTotal, overflow) =
            totalRetryDurationNanoseconds.addingReportingOverflow(attemptElapsed)
          return (totalRetries, Self.wholeSeconds(overflow ? UInt64.max : actualTotal))
        }
        let requestRetries = max(0, attempts - 1)
        let retryWord = requestRetries == 1 ? "retry" : "retries"
        return AppleStubBuilderError.ipswArchiveError(
          "Apple CDN request failed after \(attempts) attempts (\(requestRetries) \(retryWord), "
            + "\(totalSeconds) s spent on failed attempts and backoff, "
            + "per-request limit \(attempts) attempts; \(totalRetriesCount) total across the "
            + "download); last error: \(lastError); check your network connection and try again"
        )
      }

      private static func wholeSeconds(_ nanoseconds: UInt64) -> UInt64 {
        let (rounded, overflow) = nanoseconds.addingReportingOverflow(500_000_000)
        return (overflow ? UInt64.max : rounded) / 1_000_000_000
      }
    }

    public let isOTA: Bool
    private let url: URL
    private let totalSize: UInt64
    public var archiveSizeBytes: UInt64? { totalSize }
    private let entries: [String: ZIPCentralDirectoryRecord]
    private let orderedPaths: [String]
    private let session: URLSession
    private let maxAttempts: Int
    private let retrySleep: @Sendable (UInt64) throws -> Void
    private let retryBudget: DownloadRetryBudget

    public convenience init(url: URL, isOTA: Bool, expectedPin: FirmwarePin? = nil) throws {
      try self.init(
        url: url,
        isOTA: isOTA,
        expectedPin: expectedPin,
        sessionConfiguration: nil,
        maxAttempts: Self.defaultMaxAttempts,
        maxTotalRetries: Self.defaultMaxTotalRetries,
        maxRetryStreakDurationNanoseconds: Self.defaultMaxRetryStreakDurationNanoseconds,
        resetSuccessThreshold: Self.defaultResetSuccessThreshold,
        retrySleep: Self.defaultRetrySleep,
        nowNanoseconds: { DispatchTime.now().uptimeNanoseconds }
      )
    }

    init(
      url: URL,
      isOTA: Bool,
      expectedPin: FirmwarePin? = nil,
      sessionConfiguration: URLSessionConfiguration? = nil,
      maxAttempts: Int = AppleCDNRangeIPSWArchive.defaultMaxAttempts,
      maxTotalRetries: Int = AppleCDNRangeIPSWArchive.defaultMaxTotalRetries,
      maxRetryStreakDurationNanoseconds: UInt64 =
        AppleCDNRangeIPSWArchive.defaultMaxRetryStreakDurationNanoseconds,
      resetSuccessThreshold: Int = AppleCDNRangeIPSWArchive.defaultResetSuccessThreshold,
      retrySleep: @escaping @Sendable (UInt64) throws -> Void =
        AppleCDNRangeIPSWArchive.defaultRetrySleep,
      nowNanoseconds: @escaping @Sendable () -> UInt64 = { DispatchTime.now().uptimeNanoseconds }
    ) throws {
      try StubIPSWURLValidator.validateRemoteURL(url)
      let effectiveMaxAttempts = max(1, maxAttempts)
      let budget = DownloadRetryBudget(
        maxTotalRetries: maxTotalRetries,
        maxRetryStreakDurationNanoseconds: maxRetryStreakDurationNanoseconds,
        resetSuccessThreshold: resetSuccessThreshold,
        nowNanoseconds: nowNanoseconds
      )
      self.url = url
      self.isOTA = isOTA
      self.maxAttempts = effectiveMaxAttempts
      self.retrySleep = retrySleep
      self.retryBudget = budget

      let config: URLSessionConfiguration
      if let sessionConfiguration {
        config = sessionConfiguration
      } else {
        config = URLSessionConfiguration.ephemeral
        config.httpCookieStorage = nil
        config.urlCache = nil
        config.timeoutIntervalForRequest = 45
        config.timeoutIntervalForResource = 300
      }
      let createdSession = URLSession(
        configuration: config,
        delegate: AllowlistedRedirectDelegate(),
        delegateQueue: nil
      )
      do {
        let fetchedSize = try Self.fetchContentLength(
          url: url,
          session: createdSession,
          maxAttempts: effectiveMaxAttempts,
          retrySleep: retrySleep,
          retryBudget: budget
        )
        if let expectedPin, fetchedSize != expectedPin.sourceBytes {
          throw AppleStubBuilderError.pinnedSourceMismatch(
            build: expectedPin.build,
            detail:
              "expected \(expectedPin.sourceBytes) bytes before reading ZIP directory, "
              + "got \(fetchedSize)"
          )
        }
        let parsed = try ZIPCentralDirectoryParser.parse(totalSize: fetchedSize) {
          offset, length in
          try Self.fetchRange(
            url: url,
            session: createdSession,
            offset: offset,
            length: length,
            totalSize: fetchedSize,
            maxAttempts: effectiveMaxAttempts,
            retrySleep: retrySleep,
            retryBudget: budget
          )
        }
        var map = [String: ZIPCentralDirectoryRecord]()
        var ordered = [String]()
        for record in parsed {
          map[record.info.path] = record
          ordered.append(record.info.path)
        }
        self.session = createdSession
        self.totalSize = fetchedSize
        self.entries = map
        self.orderedPaths = ordered
      } catch {
        createdSession.invalidateAndCancel()
        throw error
      }
    }

    deinit {
      session.invalidateAndCancel()
    }

    public func listEntryPaths() throws -> [String] {
      orderedPaths
    }

    public func entryInfo(at path: String) throws -> StubIPSWEntryInfo? {
      entries[path]?.info
    }

    public func readEntry(at path: String) throws -> Data {
      guard let entry = entries[path] else {
        throw AppleStubBuilderError.ipswArchiveError("ZIP member not found: \(path)")
      }
      guard entry.info.uncompressedSize <= Self.maxInMemoryReadBytes else {
        throw AppleStubBuilderError.ipswArchiveError(
          "ZIP member \(path) exceeds in-memory read limit; use streamEntry"
        )
      }
      var collected = Data()
      collected.reserveCapacity(Int(min(entry.info.uncompressedSize, 64 * 1_024 * 1_024)))
      try streamEntry(at: path, chunkSize: 1_048_576) { chunk in
        collected.append(chunk)
      }
      return collected
    }

    public func streamEntry(
      at path: String,
      chunkSize: Int,
      consumer: (Data) throws -> Void
    ) throws {
      guard let entry = entries[path] else {
        throw AppleStubBuilderError.ipswArchiveError("ZIP member not found: \(path)")
      }
      try ZIPCentralDirectoryParser.streamMember(
        totalSize: totalSize,
        localHeaderOffset: entry.localHeaderOffset,
        compressionMethod: entry.compressionMethod,
        compressedSize: entry.compressedSize,
        uncompressedSize: entry.info.uncompressedSize,
        expectedCRC32: entry.info.crc32,
        chunkSize: max(chunkSize, 65_536),
        readRange: { offset, length in
          try Self.fetchRange(
            url: self.url,
            session: self.session,
            offset: offset,
            length: length,
            totalSize: self.totalSize,
            maxAttempts: self.maxAttempts,
            retrySleep: self.retrySleep,
            retryBudget: self.retryBudget
          )
        },
        consumer: consumer
      )
    }

    private static func defaultRetrySleep(_ nanoseconds: UInt64) throws {
      // Sleep in short slices so task cancellation stays responsive during
      // longer Wi-Fi/DNS backoff waits.
      var remaining = nanoseconds
      let sliceMax: UInt64 = 100_000_000
      while remaining > 0 {
        try Task.checkCancellation()
        let slice = min(remaining, sliceMax)
        var req = timespec(
          tv_sec: Int(slice / 1_000_000_000),
          tv_nsec: Int(slice % 1_000_000_000)
        )
        var rem = timespec(tv_sec: 0, tv_nsec: 0)
        while nanosleep(&req, &rem) == -1 && errno == EINTR {
          try Task.checkCancellation()
          req = rem
        }
        remaining -= slice
      }
      try Task.checkCancellation()
    }

    private static func retryDelayNanoseconds(afterAttempt attempt: Int) -> UInt64 {
      let index = min(max(0, attempt - 1), retryDelaysNanoseconds.count - 1)
      return retryDelaysNanoseconds[index]
    }

    private static func isRetryableHTTPStatus(_ statusCode: Int) -> Bool {
      statusCode == 408 || statusCode == 429 || (500...599).contains(statusCode)
    }

    private static func isRetryableTransportError(_ error: any Error) -> Bool {
      if error is CancellationError {
        return false
      }
      if let urlError = error as? URLError {
        return retryableURLErrorCodes.contains(urlError.code)
      }
      let nsError = error as NSError
      if nsError.domain == NSURLErrorDomain {
        return retryableURLErrorCodes.contains(URLError.Code(rawValue: nsError.code))
      }
      return false
    }

    private static func fetchContentLength(
      url: URL,
      session: URLSession,
      maxAttempts: Int,
      retrySleep: @Sendable (UInt64) throws -> Void,
      retryBudget: DownloadRetryBudget
    ) throws -> UInt64 {
      var request = URLRequest(url: url)
      request.httpMethod = "HEAD"
      request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
      let (_, response) = try performSynchronousRequest(
        request,
        session: session,
        maxAttempts: maxAttempts,
        retrySleep: retrySleep,
        retryBudget: retryBudget
      )
      guard response.statusCode == 200,
        let rawLength = response.value(forHTTPHeaderField: "Content-Length"),
        let length = UInt64(rawLength),
        length >= 22
      else {
        throw AppleStubBuilderError.ipswArchiveError(
          "Apple CDN HEAD request failed with HTTP \(response.statusCode)"
        )
      }
      return length
    }

    private static func fetchRange(
      url: URL,
      session: URLSession,
      offset: UInt64,
      length: Int,
      totalSize: UInt64,
      maxAttempts: Int,
      retrySleep: @Sendable (UInt64) throws -> Void,
      retryBudget: DownloadRetryBudget
    ) throws -> Data {
      guard length >= 0 else {
        throw AppleStubBuilderError.ipswArchiveError("negative ZIP range length")
      }
      guard length > 0 else { return Data() }
      let (exclusiveEnd, overflow) = offset.addingReportingOverflow(UInt64(length))
      guard !overflow, exclusiveEnd <= totalSize else {
        throw AppleStubBuilderError.ipswArchiveError("ZIP range exceeds remote archive size")
      }
      let end = exclusiveEnd - 1
      var request = URLRequest(url: url)
      request.httpMethod = "GET"
      request.setValue("bytes=\(offset)-\(end)", forHTTPHeaderField: "Range")
      request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
      let expectedRange = "bytes \(offset)-\(end)/\(totalSize)"
      let (data, response) = try performSynchronousRequest(
        request,
        session: session,
        maxAttempts: maxAttempts,
        retrySleep: retrySleep,
        retryBudget: retryBudget
      ) { body, httpResponse in
        let contentEncoding = (httpResponse.value(forHTTPHeaderField: "Content-Encoding") ?? "")
          .trimmingCharacters(in: .whitespacesAndNewlines)
          .lowercased()
        let headersMatch =
          httpResponse.statusCode == 206
          && httpResponse.value(forHTTPHeaderField: "Content-Range") == expectedRange
          && httpResponse.value(forHTTPHeaderField: "Content-Length") == String(length)
          && (contentEncoding.isEmpty || contentEncoding == "identity")
        guard headersMatch else {
          return .failImmediately
        }
        if body.count == length {
          return .accept
        }
        // Only retry a cut-off body (fewer bytes than the validated Content-Length);
        // the partial buffer is discarded so a retry never writes duplicate bytes.
        return body.count < length ? .retry : .failImmediately
      }
      let contentEncoding = (response.value(forHTTPHeaderField: "Content-Encoding") ?? "")
        .trimmingCharacters(in: .whitespacesAndNewlines)
        .lowercased()
      guard response.statusCode == 206,
        data.count == length,
        response.value(forHTTPHeaderField: "Content-Range") == expectedRange,
        response.value(forHTTPHeaderField: "Content-Length") == String(length),
        contentEncoding.isEmpty || contentEncoding == "identity"
      else {
        throw AppleStubBuilderError.ipswArchiveError(
          "Apple CDN range fetch failed header/length check (status \(response.statusCode), bytes \(data.count))"
        )
      }
      return data
    }

    private static func performSingleSynchronousAttempt(
      _ request: URLRequest,
      session: URLSession
    ) throws -> (Data, HTTPURLResponse) {
      try Task.checkCancellation()
      let box = SyncHTTPResultBox()
      let sem = DispatchSemaphore(value: 0)
      let task = session.dataTask(with: request) { data, response, error in
        box.store(data: data, response: response, error: error)
        sem.signal()
      }
      task.resume()
      while sem.wait(timeout: .now() + .milliseconds(50)) == .timedOut {
        if Task.isCancelled {
          task.cancel()
          _ = sem.wait(timeout: .now() + .seconds(2))
          throw CancellationError()
        }
      }
      try Task.checkCancellation()
      let (data, response, error) = box.load()
      if let error {
        // When URLSession delivers both a permanent non-retryable HTTP response
        // (e.g., 403/404) and a connection-drop transport error, surface the
        // HTTP response immediately instead of retrying the transport error.
        if let httpResponse = response as? HTTPURLResponse {
          if let finalURL = httpResponse.url {
            try StubIPSWURLValidator.validateRemoteURL(finalURL)
          }
          if !(200...299).contains(httpResponse.statusCode)
            && !isRetryableHTTPStatus(httpResponse.statusCode)
          {
            return (data ?? Data(), httpResponse)
          }
        }
        throw error
      }
      guard let httpResponse = response as? HTTPURLResponse else {
        throw AppleStubBuilderError.ipswArchiveError("non-HTTP response from Apple CDN")
      }
      if let finalURL = httpResponse.url {
        try StubIPSWURLValidator.validateRemoteURL(finalURL)
      }
      return (data ?? Data(), httpResponse)
    }

    private static func describeRetryableError(_ error: any Error) -> String {
      if let urlError = error as? URLError {
        return "\(urlError.localizedDescription) (URLError \(urlError.code.rawValue))"
      }
      return error.localizedDescription
    }

    private static func performSynchronousRequest(
      _ request: URLRequest,
      session: URLSession,
      maxAttempts: Int = AppleCDNRangeIPSWArchive.defaultMaxAttempts,
      retrySleep: @Sendable (UInt64) throws -> Void =
        AppleCDNRangeIPSWArchive.defaultRetrySleep,
      retryBudget: DownloadRetryBudget,
      validateResponse: ((Data, HTTPURLResponse) -> ResponseRetryDisposition)? = nil
    ) throws -> (Data, HTTPURLResponse) {
      let attempts = max(1, maxAttempts)
      for attempt in 1...attempts {
        try Task.checkCancellation()
        let attemptStart = retryBudget.currentNanoseconds()
        let data: Data
        let response: HTTPURLResponse
        do {
          (data, response) = try performSingleSynchronousAttempt(request, session: session)
          try Task.checkCancellation()
        } catch {
          try Task.checkCancellation()
          if isRetryableTransportError(error) {
            if attempt < attempts {
              let delay = retryDelayNanoseconds(afterAttempt: attempt)
              try retryBudget.consumeRetry(
                failedAttemptStartNanoseconds: attemptStart,
                plannedDelayNanoseconds: delay,
                lastError: describeRetryableError(error)
              )
              let sleepStart = retryBudget.currentNanoseconds()
              try retrySleep(delay)
              retryBudget.recordSleepElapsed(since: sleepStart)
              continue
            }
            if attempts > 1 {
              throw retryBudget.exhaustedAttemptsError(
                attempts: attempts,
                failedAttemptStartNanoseconds: attemptStart,
                lastError: describeRetryableError(error)
              )
            }
          }
          if error is AppleStubBuilderError || error is CancellationError {
            throw error
          }
          throw AppleStubBuilderError.ipswArchiveError(
            "Apple CDN request failed: \(error.localizedDescription)"
          )
        }

        if isRetryableHTTPStatus(response.statusCode) {
          if attempt < attempts {
            let delay = retryDelayNanoseconds(afterAttempt: attempt)
            try retryBudget.consumeRetry(
              failedAttemptStartNanoseconds: attemptStart,
              plannedDelayNanoseconds: delay,
              lastError: "HTTP \(response.statusCode)"
            )
            let sleepStart = retryBudget.currentNanoseconds()
            try retrySleep(delay)
            retryBudget.recordSleepElapsed(since: sleepStart)
            continue
          }
          if attempts > 1 {
            throw retryBudget.exhaustedAttemptsError(
              attempts: attempts,
              failedAttemptStartNanoseconds: attemptStart,
              lastError: "HTTP \(response.statusCode)"
            )
          }
          return (data, response)
        }

        if let validateResponse {
          switch validateResponse(data, response) {
          case .accept:
            retryBudget.recordSuccess(hadRetries: attempt > 1)
            return (data, response)
          case .failImmediately:
            return (data, response)
          case .retry:
            if attempt < attempts {
              let delay = retryDelayNanoseconds(afterAttempt: attempt)
              try retryBudget.consumeRetry(
                failedAttemptStartNanoseconds: attemptStart,
                plannedDelayNanoseconds: delay,
                lastError: "truncated response body (\(data.count) bytes received)"
              )
              let sleepStart = retryBudget.currentNanoseconds()
              try retrySleep(delay)
              retryBudget.recordSleepElapsed(since: sleepStart)
              continue
            }
            if attempts > 1 {
              throw retryBudget.exhaustedAttemptsError(
                attempts: attempts,
                failedAttemptStartNanoseconds: attemptStart,
                lastError: "truncated response body (\(data.count) bytes received)"
              )
            }
            return (data, response)
          }
        }
        if (200...299).contains(response.statusCode) {
          retryBudget.recordSuccess(hadRetries: attempt > 1)
        }
        return (data, response)
      }
      throw AppleStubBuilderError.ipswArchiveError("Apple CDN request failed after retries")
    }
  }

  private final class SyncHTTPResultBox: @unchecked Sendable {
    private let lock = NSLock()
    private var data: Data?
    private var response: URLResponse?
    private var error: (any Error)?

    func store(data: Data?, response: URLResponse?, error: (any Error)?) {
      lock.withLock {
        self.data = data
        self.response = response
        self.error = error
      }
    }

    func load() -> (Data?, URLResponse?, (any Error)?) {
      lock.withLock { (data, response, error) }
    }
  }

  struct ZIPCentralDirectoryRecord {
    let info: StubIPSWEntryInfo
    let compressionMethod: UInt16
    let compressedSize: UInt64
    let localHeaderOffset: UInt64
  }

  enum ZIPCentralDirectoryParser {
    private static let eocdSignature: UInt32 = 0x0605_4b50
    private static let zip64LocatorSignature: UInt32 = 0x0706_4b50
    private static let zip64EOCDSignature: UInt32 = 0x0606_4b50
    private static let centralFileSignature: UInt32 = 0x0201_4b50
    private static let localFileSignature: UInt32 = 0x0403_4b50

    static func parse(
      totalSize: UInt64,
      readRange: (_ offset: UInt64, _ length: Int) throws -> Data
    ) throws -> [ZIPCentralDirectoryRecord] {
      guard totalSize >= 22 else {
        throw AppleStubBuilderError.ipswArchiveError("ZIP file too small")
      }
      let tailLength = Int(min(totalSize, 65_557))
      let tailOffset = totalSize - UInt64(tailLength)
      let tail = try readRange(tailOffset, tailLength)

      var eocdRelative: Int?
      var cursor = tail.count - 22
      while cursor >= 0 {
        if readLE32(tail, at: cursor) == eocdSignature {
          let commentLen = Int(readLE16(tail, at: cursor + 20))
          if cursor + 22 + commentLen == tail.count {
            eocdRelative = cursor
            break
          }
        }
        cursor -= 1
      }
      guard let eocdIdx = eocdRelative else {
        throw AppleStubBuilderError.ipswArchiveError("ZIP End-of-Central-Directory not found")
      }

      var entryCount = UInt64(readLE16(tail, at: eocdIdx + 10))
      var cdSize = UInt64(readLE32(tail, at: eocdIdx + 12))
      var cdOffset = UInt64(readLE32(tail, at: eocdIdx + 16))

      if entryCount == 0xFFFF || cdSize == 0xFFFF_FFFF || cdOffset == 0xFFFF_FFFF {
        let eocdAbsolute = tailOffset + UInt64(eocdIdx)
        guard eocdAbsolute >= 20 else {
          throw AppleStubBuilderError.ipswArchiveError("ZIP64 locator out of bounds")
        }
        let locator = try readRange(eocdAbsolute - 20, 20)
        guard readLE32(locator, at: 0) == zip64LocatorSignature else {
          throw AppleStubBuilderError.ipswArchiveError("ZIP64 EOCD locator missing")
        }
        let zip64Offset = readLE64(locator, at: 8)
        let (zip64End, zip64Overflow) = zip64Offset.addingReportingOverflow(56)
        guard !zip64Overflow, zip64End <= totalSize else {
          throw AppleStubBuilderError.ipswArchiveError("ZIP64 EOCD record out of bounds")
        }
        let zip64 = try readRange(zip64Offset, 56)
        guard readLE32(zip64, at: 0) == zip64EOCDSignature else {
          throw AppleStubBuilderError.ipswArchiveError("ZIP64 EOCD record missing")
        }
        entryCount = readLE64(zip64, at: 32)
        cdSize = readLE64(zip64, at: 40)
        cdOffset = readLE64(zip64, at: 48)
      }

      let (cdEnd, cdOverflow) = cdOffset.addingReportingOverflow(cdSize)
      guard cdSize <= 128 * 1_024 * 1_024, !cdOverflow, cdEnd <= totalSize else {
        throw AppleStubBuilderError.ipswArchiveError("ZIP Central Directory bounds invalid")
      }
      let cdData = try readRange(cdOffset, Int(cdSize))
      var records = [ZIPCentralDirectoryRecord]()
      records.reserveCapacity(Int(min(entryCount, 65_536)))

      var pos = 0
      while pos < cdData.count {
        guard pos + 46 <= cdData.count,
          readLE32(cdData, at: pos) == centralFileSignature
        else {
          throw AppleStubBuilderError.ipswArchiveError("corrupt ZIP Central Directory header")
        }
        let method = readLE16(cdData, at: pos + 10)
        let crc = readLE32(cdData, at: pos + 16)
        var compSize = UInt64(readLE32(cdData, at: pos + 20))
        var uncompSize = UInt64(readLE32(cdData, at: pos + 24))
        let nameLen = Int(readLE16(cdData, at: pos + 28))
        let extraLen = Int(readLE16(cdData, at: pos + 30))
        let commentLen = Int(readLE16(cdData, at: pos + 32))
        let extAttrs = readLE32(cdData, at: pos + 38)
        var localOffset = UInt64(readLE32(cdData, at: pos + 42))

        let nameStart = pos + 46
        let extraStart = nameStart + nameLen
        let nextPos = extraStart + extraLen + commentLen
        guard nextPos <= cdData.count else {
          throw AppleStubBuilderError.ipswArchiveError("truncated ZIP Central Directory entry")
        }
        guard
          let name = String(data: cdData.subdata(in: nameStart..<extraStart), encoding: .utf8)
        else {
          throw AppleStubBuilderError.ipswArchiveError("non-UTF8 ZIP member name")
        }

        if compSize == 0xFFFF_FFFF || uncompSize == 0xFFFF_FFFF || localOffset == 0xFFFF_FFFF {
          var exPos = extraStart
          let exEnd = extraStart + extraLen
          while exPos + 4 <= exEnd {
            let headerID = readLE16(cdData, at: exPos)
            let fieldLen = Int(readLE16(cdData, at: exPos + 2))
            let bodyStart = exPos + 4
            guard bodyStart + fieldLen <= exEnd else { break }
            if headerID == 0x0001 {
              var cursor = bodyStart
              if uncompSize == 0xFFFF_FFFF, cursor + 8 <= bodyStart + fieldLen {
                uncompSize = readLE64(cdData, at: cursor)
                cursor += 8
              }
              if compSize == 0xFFFF_FFFF, cursor + 8 <= bodyStart + fieldLen {
                compSize = readLE64(cdData, at: cursor)
                cursor += 8
              }
              if localOffset == 0xFFFF_FFFF, cursor + 8 <= bodyStart + fieldLen {
                localOffset = readLE64(cdData, at: cursor)
              }
              break
            }
            exPos = bodyStart + fieldLen
          }
        }

        let unixMode = (extAttrs >> 16) & 0xFFFF
        let isSymlink = (unixMode & UInt32(S_IFMT)) == UInt32(S_IFLNK)
        let isDirectory = name.hasSuffix("/") || (unixMode & UInt32(S_IFMT)) == UInt32(S_IFDIR)
        let info = StubIPSWEntryInfo(
          path: name,
          uncompressedSize: uncompSize,
          crc32: crc,
          isDirectory: isDirectory,
          isSymbolicLink: isSymlink
        )
        records.append(
          ZIPCentralDirectoryRecord(
            info: info,
            compressionMethod: method,
            compressedSize: compSize,
            localHeaderOffset: localOffset
          )
        )
        pos = nextPos
      }

      return records
    }

    static func streamMember(
      totalSize: UInt64,
      localHeaderOffset: UInt64,
      compressionMethod: UInt16,
      compressedSize: UInt64,
      uncompressedSize: UInt64,
      expectedCRC32: UInt32,
      chunkSize: Int,
      readRange: (_ offset: UInt64, _ length: Int) throws -> Data,
      consumer: (Data) throws -> Void
    ) throws {
      let (headerEnd, headerOverflow) = localHeaderOffset.addingReportingOverflow(30)
      guard !headerOverflow, headerEnd <= totalSize else {
        throw AppleStubBuilderError.ipswArchiveError("ZIP local file header out of bounds")
      }
      let localHeader = try readRange(localHeaderOffset, 30)
      guard readLE32(localHeader, at: 0) == localFileSignature else {
        throw AppleStubBuilderError.ipswArchiveError("invalid ZIP local file header")
      }
      let nameLen = UInt64(readLE16(localHeader, at: 26))
      let extraLen = UInt64(readLE16(localHeader, at: 28))
      let (afterName, ov1) = headerEnd.addingReportingOverflow(nameLen)
      let (dataOffset, ov2) = afterName.addingReportingOverflow(extraLen)
      let (dataEnd, ov3) = dataOffset.addingReportingOverflow(compressedSize)
      guard !ov1, !ov2, !ov3, dataEnd <= totalSize else {
        throw AppleStubBuilderError.ipswArchiveError("ZIP member payload exceeds archive bounds")
      }

      var crcAccum = uLong(zlib.crc32(0, nil, 0))
      var totalProduced: UInt64 = 0

      switch compressionMethod {
      case 0:  // STORE
        guard compressedSize == uncompressedSize else {
          throw AppleStubBuilderError.ipswArchiveError("stored ZIP member size mismatch")
        }
        var remaining = compressedSize
        var cursor = dataOffset
        while remaining > 0 {
          let toRead = Int(min(remaining, UInt64(chunkSize)))
          let chunk = try readRange(cursor, toRead)
          crcAccum = updateCRC(crcAccum, with: chunk)
          totalProduced += UInt64(chunk.count)
          try consumer(chunk)
          cursor += UInt64(chunk.count)
          remaining -= UInt64(chunk.count)
        }
      case 8:  // DEFLATE (raw deflate via Apple Compression COMPRESSION_ZLIB)
        var stream = compression_stream(
          dst_ptr: UnsafeMutablePointer<UInt8>(bitPattern: 1)!,
          dst_size: 0,
          src_ptr: UnsafePointer<UInt8>(bitPattern: 1)!,
          src_size: 0,
          state: nil
        )
        guard
          compression_stream_init(&stream, COMPRESSION_STREAM_DECODE, COMPRESSION_ZLIB)
            == COMPRESSION_STATUS_OK
        else {
          throw AppleStubBuilderError.ipswArchiveError("failed to initialize DEFLATE decoder")
        }
        defer { compression_stream_destroy(&stream) }

        var remaining = compressedSize
        var cursor = dataOffset
        var outBuffer = [UInt8](repeating: 0, count: chunkSize)
        var finished = false
        while !finished {
          let inBytes: Data
          if remaining > 0 {
            let toRead = Int(min(remaining, UInt64(chunkSize)))
            inBytes = try readRange(cursor, toRead)
            cursor += UInt64(inBytes.count)
            remaining -= UInt64(inBytes.count)
          } else {
            inBytes = Data()
          }
          let flags: Int32 = remaining == 0 ? Int32(COMPRESSION_STREAM_FINALIZE.rawValue) : 0
          try inBytes.withUnsafeBytes { inRaw in
            stream.src_ptr =
              inRaw.bindMemory(to: UInt8.self).baseAddress
              ?? UnsafePointer<UInt8>(bitPattern: 1)!
            stream.src_size = inBytes.count
            while true {
              let producedAndStatus: (Int, compression_status) = outBuffer.withUnsafeMutableBytes {
                outRaw in
                stream.dst_ptr = outRaw.bindMemory(to: UInt8.self).baseAddress!
                stream.dst_size = chunkSize
                let status = compression_stream_process(&stream, flags)
                return (chunkSize - stream.dst_size, status)
              }
              let (produced, status) = producedAndStatus
              if produced > 0 {
                let slice = Data(outBuffer[0..<produced])
                crcAccum = updateCRC(crcAccum, with: slice)
                totalProduced += UInt64(produced)
                guard totalProduced <= uncompressedSize else {
                  throw AppleStubBuilderError.ipswArchiveError(
                    "DEFLATE member exceeded declared uncompressed size"
                  )
                }
                try consumer(slice)
              }
              if status == COMPRESSION_STATUS_END {
                finished = true
                break
              }
              guard status == COMPRESSION_STATUS_OK else {
                throw AppleStubBuilderError.ipswArchiveError("DEFLATE decompression failed")
              }
              if stream.src_size == 0 && produced == 0 {
                break
              }
            }
          }
        }
      default:
        throw AppleStubBuilderError.ipswArchiveError(
          "unsupported ZIP compression method \(compressionMethod)"
        )
      }

      let actualCRC = UInt32(truncatingIfNeeded: crcAccum)
      guard totalProduced == uncompressedSize, actualCRC == expectedCRC32 else {
        throw AppleStubBuilderError.ipswArchiveError(
          "ZIP member length or CRC32 verification failed"
        )
      }
    }

    private static func updateCRC(_ accum: uLong, with data: Data) -> uLong {
      guard !data.isEmpty else { return accum }
      return data.withUnsafeBytes { raw in
        guard let ptr = raw.bindMemory(to: Bytef.self).baseAddress else { return accum }
        return zlib.crc32(accum, ptr, uInt(raw.count))
      }
    }

    private static func readLE16(_ data: Data, at offset: Int) -> UInt16 {
      UInt16(data[offset]) | (UInt16(data[offset + 1]) << 8)
    }

    private static func readLE32(_ data: Data, at offset: Int) -> UInt32 {
      UInt32(data[offset])
        | (UInt32(data[offset + 1]) << 8)
        | (UInt32(data[offset + 2]) << 16)
        | (UInt32(data[offset + 3]) << 24)
    }

    private static func readLE64(_ data: Data, at offset: Int) -> UInt64 {
      var val: UInt64 = 0
      for idx in 0..<8 {
        val |= UInt64(data[offset + idx]) << (idx * 8)
      }
      return val
    }
  }

  // MARK: - Recovery Ramdisk Ownership Tracker (st_dev Verification)

  /// Tracks `hdiutil attach` / `detach` device ownership (`st_dev`) so both
  /// normal detach and error cleanup identically refuse to detach symlinks,
  /// non-directories, unowned mountpoints, or mountpoints whose `st_dev`
  /// changed (exact port of `omarchy_stub_worker.py:1679-1803, 1973-2009`).
  public final class StubRecoveryRamdiskSession {
    public let mountPoint: URL
    public private(set) var mountedByUs: Bool = false
    public private(set) var parentDeviceID: UInt64?
    public private(set) var attachedDeviceID: UInt64?
    public private(set) var attachedDeviceNode: String?

    private let mountController: any StubMountControlling

    public init(mountPoint: URL, mountController: any StubMountControlling) {
      self.mountPoint = mountPoint.standardizedFileURL
      self.mountController = mountController
    }

    /// Verifies that `mountPoint` is a non-symlink directory owned by this
    /// session's recorded `st_dev`. Called identically by normal detach and
    /// error cleanup.
    public func verifyOwnedMount(allowAlreadyUnmounted: Bool) throws -> Bool {
      guard mountedByUs else {
        throw AppleStubBuilderError.ramdiskOwnershipViolation(
          "refusing to detach recovery mountpoint not mounted by this session"
        )
      }
      guard let attachedDev = attachedDeviceID,
        let parentDev = parentDeviceID,
        attachedDev != parentDev
      else {
        throw AppleStubBuilderError.ramdiskOwnershipViolation(
          "recovery mountpoint device ownership was not established at attach time"
        )
      }
      guard let current = try mountController.statDeviceIdentity(at: mountPoint) else {
        if allowAlreadyUnmounted {
          return false
        }
        throw AppleStubBuilderError.ramdiskOwnershipViolation(
          "recovery mountpoint disappeared before detach"
        )
      }
      guard !current.isSymbolicLink, current.isDirectory else {
        throw AppleStubBuilderError.ramdiskOwnershipViolation(
          "refusing to detach symlinked or non-directory recovery mountpoint"
        )
      }
      if allowAlreadyUnmounted && current.deviceID == parentDev {
        return false
      }
      guard current.deviceID == attachedDev else {
        throw AppleStubBuilderError.ramdiskOwnershipViolation(
          "recovery mountpoint device changed; refusing to detach unowned mount"
        )
      }
      return true
    }

    /// Attaches `imageURL` read-only at `mountPoint` and records `parent_dev`
    /// and `attached_dev`.
    public func attach(imageURL: URL) throws {
      let parentURL = mountPoint.deletingLastPathComponent()
      guard let parentIdentity = try mountController.statDeviceIdentity(at: parentURL),
        parentIdentity.isDirectory,
        !parentIdentity.isSymbolicLink
      else {
        throw AppleStubBuilderError.ramdiskOwnershipViolation(
          "recovery mountpoint parent is missing, non-directory, or symlinked"
        )
      }
      if let existing = try mountController.statDeviceIdentity(at: mountPoint) {
        guard existing.isDirectory, !existing.isSymbolicLink else {
          throw AppleStubBuilderError.ramdiskOwnershipViolation(
            "recovery mountpoint exists and is not a real directory"
          )
        }
        guard existing.deviceID == parentIdentity.deviceID else {
          throw AppleStubBuilderError.ramdiskOwnershipViolation(
            "recovery mountpoint is already mounted by another device"
          )
        }
      }
      self.parentDeviceID = parentIdentity.deviceID

      let attached = try mountController.attachDiskImage(
        imageURL: imageURL,
        mountPoint: mountPoint,
        readOnly: true
      )
      self.mountedByUs = true
      self.attachedDeviceNode = attached.deviceNode
      let deviceLabel = attached.deviceNode ?? "unknown"

      let afterAttachOpt: StubPathDeviceIdentity?
      do {
        afterAttachOpt = try mountController.statDeviceIdentity(at: mountPoint)
      } catch {
        self.attachedDeviceID = nil
        throw AppleStubBuilderError.ramdiskOwnershipViolation(
          "hdiutil attach succeeded (device: \(deviceLabel)) but post-attach lstat failed: \(error)"
        )
      }
      guard let afterAttach = afterAttachOpt,
        afterAttach.isDirectory,
        !afterAttach.isSymbolicLink,
        afterAttach.deviceID != parentIdentity.deviceID
      else {
        self.attachedDeviceID = nil
        throw AppleStubBuilderError.ramdiskOwnershipViolation(
          "hdiutil attach succeeded (device: \(deviceLabel)) but did not establish distinct st_dev ownership at mountpoint"
        )
      }
      self.attachedDeviceID = afterAttach.deviceID
    }

    /// Detaches the attached ramdisk after verifying `st_dev` ownership.
    public func detach(
      allowAlreadyUnmounted: Bool = false,
      forceFallback: Bool = false
    ) throws {
      let shouldDetach = try verifyOwnedMount(allowAlreadyUnmounted: allowAlreadyUnmounted)
      guard shouldDetach else {
        clearState()
        return
      }
      do {
        try mountController.detachDiskImage(mountPoint: mountPoint, force: false)
        clearState()
      } catch {
        guard forceFallback else { throw error }
        let stillOwned = try verifyOwnedMount(allowAlreadyUnmounted: allowAlreadyUnmounted)
        guard stillOwned else {
          clearState()
          return
        }
        try mountController.detachDiskImage(mountPoint: mountPoint, force: true)
        clearState()
      }
    }

    /// Scoped helper that attaches, executes `body`, and verifies `st_dev`
    /// ownership identically on both normal exit and error cleanup.
    public static func withAttachedImage<T>(
      imageURL: URL,
      mountPoint: URL,
      mountController: any StubMountControlling,
      body: (URL) throws -> T
    ) throws -> T {
      let session = StubRecoveryRamdiskSession(
        mountPoint: mountPoint,
        mountController: mountController
      )
      try session.attach(imageURL: imageURL)
      let result: T
      do {
        result = try body(mountPoint)
      } catch let bodyError {
        if session.mountedByUs {
          do {
            try session.detach(allowAlreadyUnmounted: true, forceFallback: true)
          } catch let cleanupError as AppleStubBuilderError {
            if case .ramdiskOwnershipViolation = cleanupError {
              throw cleanupError
            }
            throw AppleStubBuilderError.ramdiskCleanupFailed(
              bodyError: String(describing: bodyError),
              cleanupError: String(describing: cleanupError)
            )
          } catch let cleanupError {
            throw AppleStubBuilderError.ramdiskCleanupFailed(
              bodyError: String(describing: bodyError),
              cleanupError: String(describing: cleanupError)
            )
          }
        }
        throw bodyError
      }
      try session.detach(allowAlreadyUnmounted: false, forceFallback: false)
      return result
    }

    private func clearState() {
      mountedByUs = false
      attachedDeviceID = nil
      attachedDeviceNode = nil
    }
  }

  // MARK: - AppleStubBuilder

  /// Native Swift implementation of all 12 upstream `.28/stub.py` + `util.py`
  /// stub-construction responsibilities, hardened with Phase 4A/5A security
  /// invariants and direct in-process `RestoreImageCore` AEA decryption.
  public final class AppleStubBuilder: Sendable {
    public static let defaultRestoreBundlePath = "./Restore"
    public static let aeaMagic = Data("AEA1".utf8)
    public static let udifKolyMagic = Data("koly".utf8)
    public static let targetEmptyVolumeMaxUsedBytes: UInt64 = 16 * 1_024 * 1_024
    /// Maximum `CapacityInUse` admitted on macOS 27.2's spontaneous ungrouped
    /// `Update` volume in a fresh startup container. Real stub `Update` volumes
    /// have been observed around ~4.4 MiB and idle macOS `Update` volumes
    /// around 82–86 MiB; nobody has measured macOS 27.2's spontaneous `Update`
    /// volume directly yet, and a false refusal happens after macOS has already
    /// been shrunk. 128 MiB gives headroom over an idle macOS `Update` volume
    /// while still rejecting gigabyte-scale staged macOS updates.
    public static let targetEmptyUpdateVolumeMaxUsedBytes: UInt64 = 128 * 1_024 * 1_024
    public static let maxAdminUserRecoveryInfoBytes = 4 * 1_024 * 1_024

    public static let criticalAPFSRoles = ["Preboot", "Recovery", "Data", "System"]
    public static let ignoredEmptyVolumeEntries: Set<String> = [
      ".fseventsd",
      ".Spotlight-V100",
      ".Trashes",
      ".TemporaryItems",
      ".DocumentRevisions-V100",
      ".DS_Store",
    ]
    public static let skippedManifestKeys: Set<String> = [
      "BaseSystem",
      "OS",
      "Ap,SystemVolumeCanonicalMetadata",
      "RestoreRamDisk",
      "RestoreTrustCache",
    ]

    public static let defaultIAPhysicalMediaPlist = Data(
      """
      <?xml version="1.0" encoding="UTF-8"?>
      <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
      <plist version="1.0">
      <dict>
              <key>AppName</key>
              <string>Finish Installation.app</string>
              <key>ProductBuildVersion</key>
              <string>00A191</string>
              <key>ProductVersion</key>
              <string>12.1</string>
      </dict>
      </plist>

      """.utf8
    )

    public static let defaultFinishInstallationInfoPlist = Data(
      """
      <?xml version="1.0" encoding="UTF-8"?>
      <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
      <plist version="1.0">
      <dict>
              <key>CFBundleDisplayName</key>
              <string>Finish Installation</string>
              <key>CFBundleExecutable</key>
              <string>step2_launcher.sh</string>
      </dict>
      </plist>

      """.utf8
    )

    public static let defaultStep2LauncherScript = Data(
      """
      #!/bin/sh
      exec /System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal "${0%/*}/../Resources/step2.sh"

      """.utf8
    )

    /// Exact parity with `omarchy_asahi.py:363-669` and
    /// `omarchy_stub_worker.py:183-489`.
    public static let step2ScriptTemplate = #"""
      #!/bin/sh
      # SPDX-License-Identifier: MIT
      # ##TITLE##, second step. Runs in the new install's own recoveryOS.

      set -e

      VGID="##VGID##"
      PREBOOT="##PREBOOT##"
      OWNER="##OWNER##"

      self="$0"
      cd "${self%%step2.sh}"
      system_dir="$(cd ../../../; pwd)"
      os_name="${system_dir##*/}"

      BOLD="$(printf '\033[1m')"
      RST="$(printf '\033[m')"

      LOGS="/tmp/bp.txt /tmp/bless.log /tmp/bputil.log /tmp/bputil.status
      /tmp/kmutil.log /tmp/kmutil.status /tmp/kmutil.pid /tmp/kmutil.done"
      spinner_pid=""

      # Stop the kmutil whose ID is in file $1, and wait until it is gone. A process
      # that has since reused the ID is left alone.
      stop_pid_in() {
          [ -s "$1" ] || return 0
          pid="$(cat "$1")"
          if command -v ps >/dev/null 2>&1; then
              case "$(ps -p "$pid" -o args= 2>/dev/null)" in
                  *kmutil*configure-boot*) ;;
                  *) return 0 ;;
              esac
          fi
          kill "$pid" 2>/dev/null || return 0
          waited=0
          while kill -0 "$pid" 2>/dev/null; do
              if [ "$waited" -eq 20 ]; then
                  kill -9 "$pid" 2>/dev/null || true
              fi
              sleep 0.1
              waited=$((waited + 1))
          done
      }

      # On any exit: stop what this script started, restore the terminal, and
      # forget the password and the logs.
      cleanup() {
          if [ -n "$spinner_pid" ]; then
              kill "$spinner_pid" 2>/dev/null || true
              spinner_pid=""
          fi
          stop_pid_in /tmp/kmutil.pid
          stty echo 2>/dev/null || true
          PASSWORD=""
          rm -f $LOGS
      }
      trap cleanup EXIT
      # bputil runs in the foreground, so Ctrl-C reaches it. kmutil runs under
      # script on a hidden terminal; cleanup stops it through its PID file.
      trap 'echo; echo "Stopped. Run this again to finish setting up $os_name."; exit 130' INT TERM HUP

      # Spin after the current line until file $1 exists. After $2 seconds, stop
      # the process whose ID is in file $3, if one is given. Runs in the background.
      spin_until() {
          spun=0
          printf ' '
          while [ ! -e "$1" ]; do
              if [ "$spun" -eq $(($2 * 4)) ] && [ -n "$3" ]; then
                  stop_pid_in "$3"
              fi
              case $((spun % 4)) in
                  0) c='|' ;;
                  1) c='/' ;;
                  2) c='-' ;;
                  *) c='\' ;;
              esac
              printf '\b%s' "$c"
              sleep 0.25
              spun=$((spun + 1))
          done
          printf '\b '
      }

      # Run the rest of the line with a spinner after the current line, which the
      # caller ends. Its exit status lands in file $1; after $2 seconds the process
      # in file $3 is stopped.
      run_with_spinner() {
          status_file=$1
          deadline=$2
          pid_file=$3
          shift 3
          rm -f "$status_file"
          spin_until "$status_file" "$deadline" "$pid_file" &
          spinner_pid=$!
          status=0
          "$@" || status=$?
          echo "$status" >"$status_file"
          wait "$spinner_pid" 2>/dev/null || true
          spinner_pid=""
          return "$status"
      }

      bputil_now() {
          bputil ##BOOT_POLICY## -v "$VGID" -u "$OWNER" -p "$PASSWORD" >/tmp/bputil.log 2>&1
      }

      read_password() {
          printf "Password for %s: " "$OWNER"
          stty -echo
          IFS= read -r PASSWORD
          stty echo
          echo
      }

      printf '\033[2J\033[H'
      echo "${BOLD}##TITLE##${RST}"
      echo

      bputil -d -v "$VGID" >/tmp/bp.txt

      if [ -z "$OWNER" ]; then
          printf "Your macOS user name: "
          read -r OWNER
      fi

      # Whether the startup disk is this Omarchy: bless names a volume of its group.
      omarchy_is_startup() {
          boot="$(bless --getBoot 2>/dev/null)" || return 1
          [ -n "$boot" ] || return 1
          diskutil info "$boot" 2>/dev/null | grep -Eiq "^ *APFS Volume Group: +$VGID *\$" && return 0
          [ "$boot" = "$(diskutil info "$system_dir" 2>/dev/null | sed -n 's/^ *Device Node: *//p')" ]
      }

      if ! grep -q ': Paired' /tmp/bp.txt; then
          if omarchy_is_startup; then
              echo "This step needs $os_name's own Recovery. $os_name is already the"
              echo "startup disk, so the next start opens it."
          else
              echo "This step needs $os_name's own Recovery. Making $os_name the startup"
              echo "disk so that the next start opens it."
              echo
              # bless takes the known owner and the password on stdin. It exits 0
              # even when it rejects the password, so check the startup disk instead.
              # After three failures, let bless ask on its own.
              tries=0
              while :; do
                  read_password
                  printf '%s\n' "$PASSWORD" | bless --setBoot --mount "$system_dir" --user "$OWNER" --stdinpass >/tmp/bless.log 2>&1 || true
                  if omarchy_is_startup; then
                      break
                  fi
                  tries=$((tries + 1))
                  if [ "$tries" -ge 3 ]; then
                      echo "macOS asks itself now. Type your user name and password."
                      until bless --setBoot --mount "$system_dir" && omarchy_is_startup; do
                          echo "That didn't work. Press Enter to try again."
                          read -r _
                      done
                      break
                  fi
                  echo "That password didn't work for $OWNER. Try again."
                  echo
              done
              PASSWORD=""
          fi
          echo
          echo "Press Enter to shut down. Then hold the power button until you see"
          echo "'Loading startup options', choose $os_name, and log in."
          read -r _
          shutdown -h now
          exit 1
      fi

      if ! grep -q 'one true recoveryOS' /tmp/bp.txt; then
          echo "The power button was released too early to finish setting up."
          echo
          echo "Press Enter to shut down. Then hold the power button, without letting"
          echo "go, until you see 'Loading startup options', and choose $os_name."
          read -r _
          shutdown -h now
          exit 1
      fi

      echo "This lets $os_name start Linux by lowering the security level of"
      echo "$os_name only. ${BOLD}macOS keeps Full Security.${RST}"
      ##BOOT_POLICY_DISCLOSURE##
      echo
      # Ask before anything changes: bputil lowers the security level at once.
      printf "Are you sure you want to do this? (y or n) "
      read -r answer
      case "$answer" in
          y|Y|yes|Yes|YES) ;;
          *)
              echo "Nothing was changed. Run this again when you're ready."
              exit 1
              ;;
      esac
      echo

      tries=0
      while :; do
          read_password
          printf "Updating %s's security settings..." "$os_name"
          if run_with_spinner /tmp/bputil.status 0 "" bputil_now; then
              echo
              break
          fi
          # Nothing was updated: replace that line. bputil's log opens with its own
          # disclaimer, so don't show it here.
          printf '\r\033[K'
          tries=$((tries + 1))
          if [ "$tries" -ge 3 ]; then
              echo "macOS asks itself now. Type your user name and password."
              while ! bputil ##BOOT_POLICY## -v "$VGID"; do
                  echo "That didn't work. Press Enter to try again."
                  read -r _
              done
              # The typed password was rejected: never offer it to kmutil.
              PASSWORD=""
              break
          fi
          echo "That password didn't work for $OWNER. Try again."
          echo
      done

      if [ -e "/System/Volumes/iSCPreboot/$VGID/boot" ]; then
          # An external volume: kmutil looks for AdminUserRecoveryInfo.plist in the
          # wrong place.
          diskutil mount "$PREBOOT"
          preboot="$(diskutil info "$PREBOOT" | grep "Mount Point" | sed 's, *Mount Point: *,,')"
          cp -R "$preboot/$VGID/var" "/System/Volumes/iSCPreboot/$VGID/"
      fi

      printf "Installing Omarchy's boot loader..."
      # kmutil asks "are you sure" on stdin, then reads a user name and password
      # from its terminal, discarding anything typed ahead. So run it on a hidden
      # terminal (script) and type each answer once its prompt appears. The
      # password is typed with echo off, so the log never holds it. A small
      # wrapper records kmutil's own process ID, so that if kmutil fails or is
      # still running after a minute, it is stopped and the owner answers it.
      kmutil_log=/tmp/kmutil.log
      kmutil_status=/tmp/kmutil.status
      kmutil_wait_for() {
          tries=0
          while ! grep -q "$1" "$kmutil_log" 2>/dev/null; do
              [ ! -e /tmp/kmutil.done ] && [ "$tries" -lt 600 ] || return 1
              sleep 0.1
              tries=$((tries + 1))
          done
      }
      kmutil_answers() {
          kmutil_wait_for 'enter y or n' && printf 'y\n' &&
              kmutil_wait_for 'Username:' && printf '%s\n' "$OWNER" &&
              kmutil_wait_for 'Password:' && printf '%s\n' "$PASSWORD"
          # Keep kmutil's input open until it exits.
          while [ ! -e /tmp/kmutil.done ]; do
              sleep 0.1
          done
      }
      hidden_kmutil() {
          rm -f /tmp/kmutil.done
          kmutil_answers 2>/dev/null | {
              status=0
              script -q -t 0 "$kmutil_log" \
                  /bin/sh -c 'echo $$ >/tmp/kmutil.pid; exec kmutil configure-boot -c boot.bin --raw --entry-point 2048 --lowest-virtual-address 0 -v "$1"' \
                  sh "$system_dir" >/dev/null 2>&1 || status=$?
              # kmutil must not outlive script: stop it if it did, then forget its ID.
              stop_pid_in /tmp/kmutil.pid
              rm -f /tmp/kmutil.pid
              touch /tmp/kmutil.done
              exit "$status"
          }
      }
      kmutil_ok=no
      if [ -n "$PASSWORD" ] && command -v script >/dev/null 2>&1; then
          rm -f "$kmutil_log" /tmp/kmutil.pid
          if run_with_spinner "$kmutil_status" 60 /tmp/kmutil.pid hidden_kmutil; then
              kmutil_ok=yes
          fi
          echo
          stop_pid_in /tmp/kmutil.pid
      fi
      PASSWORD=""
      if [ "$kmutil_ok" != yes ]; then
          echo
          echo "macOS asks once more. Type y, then your user name and password."
          while ! kmutil configure-boot -c boot.bin --raw --entry-point 2048 --lowest-virtual-address 0 -v "$system_dir"; do
              echo "That didn't work. Press Enter to try again."
              read -r _
          done
      fi

      mount -u -w "$system_dir"
      if [ -e "$system_dir/.IAPhysicalMedia" ]; then
          mv "$system_dir/.IAPhysicalMedia" "$system_dir/IAPhysicalMedia-disabled.plist"
      fi
      if [ -e "$system_dir/System/Library/CoreServices/SystemVersion-disabled.plist" ]; then
          mv -f "$system_dir/System/Library/CoreServices/SystemVersion-disabled.plist" \
              "$system_dir/System/Library/CoreServices/SystemVersion.plist"
      fi
      cleanup

      echo
      echo "${BOLD}Done.${RST} Press Enter to restart into $os_name."
      read -r _
      reboot

      """#

    private let diskRunner: any StubDiskCommandRunning
    private let mountController: any StubMountControlling
    private let imageDecryptor: any StubImageDecrypting
    private let ipswFetcher: any StubIPSWFetching

    public init(
      diskRunner: any StubDiskCommandRunning = LiveStubDiskCommandRunner(),
      mountController: any StubMountControlling = LiveStubMountController(),
      imageDecryptor: any StubImageDecrypting = InProcessRestoreImageDecryptor(),
      ipswFetcher: any StubIPSWFetching = LiveStubIPSWFetcher()
    ) {
      self.diskRunner = diskRunner
      self.mountController = mountController
      self.imageDecryptor = imageDecryptor
      self.ipswFetcher = ipswFetcher
    }

    // MARK: - 1. Duplicate APFS Role Bug Fix (.28/stub.py:61-69)

    /// Validates and classifies every volume in an APFS container by critical
    /// role (`Preboot`, `Recovery`, `Data`, `System`).
    ///
    /// Fixes upstream `.28/stub.py:61-69`, which indexed a tuple-keyed dict
    /// (`by_role[("Data",)]`) with bare strings (`by_role.get("Data", [])`)
    /// and therefore silently ignored duplicate or multi-role APFS volumes.
    public static func validateAndClassifyContainerRoles(
      _ volumes: [APFSContainerVolumeRecord]
    ) throws -> ClassifiedAPFSContainerRoles {
      var byRole: [String: [APFSContainerVolumeRecord]] = [:]
      var updateVolumes = [APFSContainerVolumeRecord]()
      var unroled = [APFSContainerVolumeRecord]()

      for volume in volumes {
        let normalizedRoles = APFSBareStubVolumeRule.normalizedRoles(volume.roles)
        if normalizedRoles.isEmpty {
          unroled.append(volume)
          continue
        }
        let uniqueRoles = Set(normalizedRoles)
        if uniqueRoles.count != normalizedRoles.count {
          throw AppleStubBuilderError.ambiguousAPFSVolumeRoles(
            volume: volume.deviceIdentifier,
            roles: normalizedRoles
          )
        }
        let criticalHits = criticalAPFSRoles.filter { uniqueRoles.contains($0) }
        for role in criticalHits {
          byRole[role, default: []].append(volume)
        }
        if normalizedRoles == ["Update"] {
          if !APFSBareStubVolumeRule.isUngrouped(volume.volumeGroupUUID) {
            throw AppleStubBuilderError.ambiguousAPFSVolumeRoles(
              volume: volume.deviceIdentifier,
              roles: normalizedRoles
            )
          }
          updateVolumes.append(volume)
        }
      }

      for role in criticalAPFSRoles {
        let matches = byRole[role] ?? []
        if matches.count > 1 {
          throw AppleStubBuilderError.duplicateAPFSVolumeRole(
            role: role,
            volumes: matches.map(\.deviceIdentifier).sorted()
          )
        }
      }

      if updateVolumes.count > 1 {
        throw AppleStubBuilderError.duplicateAPFSVolumeRole(
          role: "Update",
          volumes: updateVolumes.map(\.deviceIdentifier).sorted()
        )
      }

      for volume in volumes {
        let normalizedRoles = APFSBareStubVolumeRule.normalizedRoles(volume.roles)
        if normalizedRoles.isEmpty || normalizedRoles == ["Update"] {
          continue
        }
        let uniqueRoles = Set(normalizedRoles)
        let criticalHits = criticalAPFSRoles.filter { uniqueRoles.contains($0) }
        if criticalHits.count != 1 || uniqueRoles.count > 1 {
          throw AppleStubBuilderError.ambiguousAPFSVolumeRoles(
            volume: volume.deviceIdentifier,
            roles: normalizedRoles
          )
        }
      }

      return ClassifiedAPFSContainerRoles(
        preboot: byRole["Preboot"]?.first,
        recovery: byRole["Recovery"]?.first,
        data: byRole["Data"]?.first,
        system: byRole["System"]?.first,
        update: updateVolumes.first,
        unroled: unroled
      )
    }

    // MARK: - 2. BuildManifest Identity Selection & RestoreBundlePath Confinement

    /// Translates an IPSW member path into its OTA equivalent when `isOTA` is
    /// true (exact port of `.28/stub.py:159-167`).
    public static func archiveMemberPath(_ relativePath: String, isOTA: Bool) -> String {
      guard isOTA else { return relativePath }
      if relativePath.hasPrefix("BootabilityBundle") {
        return "AssetData/Restore/\(relativePath)"
      }
      return "AssetData/boot/\(relativePath)"
    }

    /// Selects the unique matching build identity from `BuildManifest.plist`
    /// for `host`, produces the filtered single-identity `BuildManifest.plist`,
    /// and resolves `bootcaches.plist` `bless2.RestoreBundlePath`.
    public static func selectBuildIdentity(
      from archive: any StubIPSWArchive,
      host: StubHostIdentity,
      expectedPin: FirmwarePin? = nil
    ) throws -> StubBuildIdentity {
      let manifestPath = archiveMemberPath("BuildManifest.plist", isOTA: archive.isOTA)
      let bootcachesPath = archiveMemberPath(
        "usr/standalone/bootcaches.plist",
        isOTA: archive.isOTA
      )

      let manifestData = try archive.readEntry(at: manifestPath)
      if let expectedPin {
        let actualDigest =
          "sha256:" + SHA256.hash(data: manifestData).map { String(format: "%02x", $0) }.joined()
        guard actualDigest == expectedPin.manifestSHA256 else {
          throw AppleStubBuilderError.pinnedSourceMismatch(
            build: expectedPin.build,
            detail:
              "BuildManifest.plist SHA-256 mismatch (expected \(expectedPin.manifestSHA256), "
              + "got \(actualDigest))"
          )
        }
      }
      let bootcachesData = try archive.readEntry(at: bootcachesPath)

      guard
        var manifestDict = try PropertyListSerialization.propertyList(
          from: manifestData,
          options: [],
          format: nil
        ) as? [String: Any],
        let identities = manifestDict["BuildIdentities"] as? [[String: Any]]
      else {
        throw AppleStubBuilderError.ipswArchiveError("BuildManifest.plist is invalid")
      }

      guard
        let bootcachesDict = try PropertyListSerialization.propertyList(
          from: bootcachesData,
          options: [],
          format: nil
        ) as? [String: Any],
        let bless2 = bootcachesDict["bless2"] as? [String: Any]
      else {
        throw AppleStubBuilderError.unsafeRestoreBundlePath(
          "usr/standalone/bootcaches.plist lacks a valid bless2 dictionary"
        )
      }

      let rawRestoreBundlePath =
        (bless2["RestoreBundlePath"] as? String) ?? defaultRestoreBundlePath
      _ = try parseRestoreBundlePathComponents(rawRestoreBundlePath)

      let expectedVariant =
        archive.isOTA ? "macOS Customer Software Update" : "macOS Customer"
      let expectedBehavior = archive.isOTA ? "Update" : "Erase"
      let expectedBoardID = host.formattedBoardID.uppercased()
      let expectedChipID = host.formattedChipID.uppercased()

      var selected: [String: Any]?
      for candidate in identities {
        guard let boardID = candidate["ApBoardID"] as? String,
          let chipID = candidate["ApChipID"] as? String,
          let info = candidate["Info"] as? [String: Any],
          let deviceClass = info["DeviceClass"] as? String,
          let behavior = info["RestoreBehavior"] as? String,
          let variant = info["Variant"] as? String
        else {
          continue
        }
        if boardID.uppercased() == expectedBoardID,
          chipID.uppercased() == expectedChipID,
          deviceClass == host.deviceClass,
          behavior == expectedBehavior,
          variant == expectedVariant
        {
          selected = candidate
          break
        }
      }

      guard let selectedIdentity = selected,
        let info = selectedIdentity["Info"] as? [String: Any],
        let buildNumber = info["BuildNumber"] as? String,
        !buildNumber.isEmpty,
        let manifest = selectedIdentity["Manifest"] as? [String: Any]
      else {
        throw AppleStubBuilderError.buildIdentityNotFound(
          deviceClass: host.deviceClass,
          boardID: expectedBoardID,
          chipID: expectedChipID,
          variant: expectedVariant,
          behavior: expectedBehavior
        )
      }
      if let expectedPin, buildNumber != expectedPin.build {
        throw AppleStubBuilderError.pinnedSourceMismatch(
          build: expectedPin.build,
          detail: "BuildNumber mismatch (expected \(expectedPin.build), got \(buildNumber))"
        )
      }

      let baseSystemPath: String
      if archive.isOTA {
        // Upstream `.28/stub.py:360-362`: OTA archives store the BaseSystem
        // BXDIFF50/PBZX patch at a fixed path rather than BuildManifest.BaseSystem.
        baseSystemPath = "AssetData/payloadv2/basesystem_patches/arm64eBaseSystem.dmg"
      } else {
        guard let baseSystemEntry = manifest["BaseSystem"] as? [String: Any],
          let baseSystemInfo = baseSystemEntry["Info"] as? [String: Any],
          let resolvedPath = baseSystemInfo["Path"] as? String,
          !resolvedPath.isEmpty
        else {
          throw AppleStubBuilderError.ipswArchiveError(
            "selected build identity lacks BaseSystem manifest path"
          )
        }
        baseSystemPath = resolvedPath
      }
      _ = try validateArchiveRelativePath(baseSystemPath)
      guard try archive.entryInfo(at: baseSystemPath) != nil else {
        throw AppleStubBuilderError.ipswArchiveError(
          "BaseSystem member \(baseSystemPath) is missing from archive"
        )
      }

      var assets = [StubManifestAsset]()
      for key in manifest.keys.sorted() {
        if Self.skippedManifestKeys.contains(key) || key.hasPrefix("Cryptex") {
          continue
        }
        guard let entry = manifest[key] as? [String: Any],
          let entryInfo = entry["Info"] as? [String: Any],
          let path = entryInfo["Path"] as? String,
          !path.isEmpty
        else {
          continue
        }
        _ = try validateArchiveRelativePath(path)
        assets.append(
          StubManifestAsset(
            manifestKey: key,
            relativePath: path,
            isFUDFirmware: (entryInfo["IsFUDFirmware"] as? Bool) ?? false,
            isLoadedByiBoot: (entryInfo["IsLoadedByiBoot"] as? Bool) ?? false,
            isLoadedByiBootStage1: (entryInfo["IsLoadedByiBootStage1"] as? Bool) ?? false
          )
        )
      }

      manifestDict["BuildIdentities"] = [selectedIdentity]
      let filteredData = try PropertyListSerialization.data(
        fromPropertyList: manifestDict,
        format: .xml,
        options: 0
      )

      return StubBuildIdentity(
        buildNumber: buildNumber,
        variant: expectedVariant,
        restoreBehavior: expectedBehavior,
        deviceClass: host.deviceClass,
        boardID: (selectedIdentity["ApBoardID"] as? String) ?? expectedBoardID,
        chipID: (selectedIdentity["ApChipID"] as? String) ?? expectedChipID,
        baseSystemPath: baseSystemPath,
        restoreBundlePath: rawRestoreBundlePath,
        manifestAssets: assets,
        filteredBuildManifestPlistData: filteredData
      )
    }

    /// Parses and validates `bootcaches["bless2"]["RestoreBundlePath"]`,
    /// rejecting empty, absolute, backslash, control-character, or `..` paths.
    public static func parseRestoreBundlePathComponents(_ rawPath: String) throws -> [String] {
      guard !rawPath.isEmpty,
        !rawPath.hasPrefix("/"),
        !rawPath.contains("\\"),
        !rawPath.contains("\0"),
        rawPath.utf8.allSatisfy({ $0 >= 0x20 && $0 != 0x7F })
      else {
        throw AppleStubBuilderError.unsafeRestoreBundlePath("RestoreBundlePath is invalid")
      }
      let rawComponents = rawPath.split(separator: "/", omittingEmptySubsequences: false).map(
        String.init
      )
      guard !rawComponents.contains("..") else {
        throw AppleStubBuilderError.unsafeRestoreBundlePath(
          "RestoreBundlePath escapes Preboot volume group"
        )
      }
      let filtered = rawComponents.filter { !$0.isEmpty && $0 != "." }
      guard !filtered.isEmpty else {
        throw AppleStubBuilderError.unsafeRestoreBundlePath(
          "RestoreBundlePath must name a subdirectory"
        )
      }
      return filtered
    }

    /// Strictly confines `RestoreBundlePath` inside `prebootVolumeGroupRoot`
    /// using `O_NOFOLLOW` at every component (exact port of
    /// `omarchy_stub_worker.py:2049-2113`).
    public static func validateRestoreBundlePath(
      prebootVolumeGroupRoot: URL,
      rawPath: String,
      requireExists: Bool = false
    ) throws -> URL {
      let components = try parseRestoreBundlePathComponents(rawPath)
      do {
        try StubFilesystemGuard.rejectNonSystemSymlinkAncestors(
          of: prebootVolumeGroupRoot,
          leafMustExist: requireExists
        )
      } catch {
        throw AppleStubBuilderError.unsafeRestoreBundlePath(
          "Preboot volume group root traverses an unsafe symlink"
        )
      }

      var rootStat = stat()
      if lstat(prebootVolumeGroupRoot.path, &rootStat) != 0 {
        if errno == ENOENT && !requireExists {
          return components.reduce(prebootVolumeGroupRoot) {
            $0.appendingPathComponent($1, isDirectory: true)
          }
        }
        throw AppleStubBuilderError.unsafeRestoreBundlePath(
          "Preboot volume group root is missing or inaccessible"
        )
      }
      guard (rootStat.st_mode & S_IFMT) == S_IFDIR else {
        throw AppleStubBuilderError.unsafeRestoreBundlePath(
          "Preboot volume group root is not a real directory"
        )
      }

      var currentFD = Darwin.open(
        prebootVolumeGroupRoot.path,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard currentFD >= 0 else {
        throw AppleStubBuilderError.unsafeRestoreBundlePath(
          "cannot open Preboot volume group root safely"
        )
      }
      defer { StubFilesystemGuard.closeFD(currentFD) }

      var openedStat = stat()
      guard fstat(currentFD, &openedStat) == 0,
        openedStat.st_dev == rootStat.st_dev,
        openedStat.st_ino == rootStat.st_ino
      else {
        throw AppleStubBuilderError.unsafeRestoreBundlePath(
          "Preboot volume group root changed while inspecting"
        )
      }

      for component in components {
        var compStat = stat()
        if fstatat(currentFD, component, &compStat, AT_SYMLINK_NOFOLLOW) != 0 {
          if errno == ENOENT && !requireExists {
            break
          }
          throw AppleStubBuilderError.unsafeRestoreBundlePath(
            "RestoreBundlePath component \(component) is missing"
          )
        }
        guard (compStat.st_mode & S_IFMT) == S_IFDIR else {
          throw AppleStubBuilderError.unsafeRestoreBundlePath(
            "RestoreBundlePath component \(component) is symlinked or not a directory"
          )
        }
        let nextFD = openat(
          currentFD,
          component,
          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
        )
        guard nextFD >= 0 else {
          throw AppleStubBuilderError.unsafeRestoreBundlePath(
            "cannot open RestoreBundlePath component \(component)"
          )
        }
        StubFilesystemGuard.closeFD(currentFD)
        currentFD = nextFD
      }

      return components.reduce(prebootVolumeGroupRoot) {
        $0.appendingPathComponent($1, isDirectory: true)
      }
    }

    // MARK: - 3. AdminUserRecoveryInfo Validation & Preboot Bootstrap

    /// Strictly parses and validates `AdminUserRecoveryInfo.plist` requiring a
    /// non-empty dictionary where every user has non-empty `GeneratedUID` and
    /// `RealName` strings (exact parity with `omarchy_stub_worker.py:3513-3538`).
    public static func parseAndValidateAdminUserRecoveryInfo(
      _ plistData: Data
    ) throws -> [String: StubAdminUserRecord] {
      guard !plistData.isEmpty, plistData.count <= maxAdminUserRecoveryInfoBytes else {
        throw AppleStubBuilderError.invalidAdminUserRecoveryInfo(
          "AdminUserRecoveryInfo.plist is empty or exceeds 4 MiB limit"
        )
      }
      guard
        let parsed = try? PropertyListSerialization.propertyList(
          from: plistData,
          options: [],
          format: nil
        ) as? [String: Any],
        !parsed.isEmpty
      else {
        throw AppleStubBuilderError.invalidAdminUserRecoveryInfo(
          "AdminUserRecoveryInfo.plist must be a non-empty dictionary"
        )
      }

      var result = [String: StubAdminUserRecord]()
      for (username, rawValue) in parsed {
        guard !username.isEmpty,
          let record = rawValue as? [String: Any],
          let generatedUID = record["GeneratedUID"] as? String,
          !generatedUID.isEmpty,
          let realName = record["RealName"] as? String,
          !realName.isEmpty
        else {
          throw AppleStubBuilderError.invalidAdminUserRecoveryInfo(
            "AdminUserRecoveryInfo.plist entry lacks valid GeneratedUID or RealName"
          )
        }
        result[username] = StubAdminUserRecord(uid: generatedUID, realName: realName)
      }
      return result
    }

    /// Reads, validates, copies, and locks (`SF_IMMUTABLE` / `schg`) source
    /// macOS `AdminUserRecoveryInfo.plist` into the target Preboot volume.
    public func copyAdminUsers(
      sourcePrebootMount: URL,
      sourceVolumeGroupUUID: String,
      targetPrebootMount: URL,
      targetVolumeGroupUUID: String
    ) throws -> (targetURL: URL, adminUsers: [String: StubAdminUserRecord]) {
      let (rawPlist, adminUsers) = try readAndValidateSourceAdminUsers(
        sourcePrebootMount: sourcePrebootMount,
        sourceVolumeGroupUUID: sourceVolumeGroupUUID
      )

      let targetDBDir =
        targetPrebootMount
        .appendingPathComponent(targetVolumeGroupUUID, isDirectory: true)
        .appendingPathComponent("var", isDirectory: true)
        .appendingPathComponent("db", isDirectory: true)
      try StubFilesystemGuard.createDirectoryHierarchy(
        under: targetPrebootMount,
        components: [targetVolumeGroupUUID, "var", "db"],
        mode: 0o755
      )

      let targetPlistURL = targetDBDir.appendingPathComponent(
        "AdminUserRecoveryInfo.plist",
        isDirectory: false
      )
      var existingStat = stat()
      if lstat(targetPlistURL.path, &existingStat) == 0 {
        guard (existingStat.st_mode & S_IFMT) == S_IFREG else {
          throw AppleStubBuilderError.unsafeFilesystemPath(
            "target AdminUserRecoveryInfo.plist is not a regular file"
          )
        }
        try mountController.setImmutableFlag(at: targetPlistURL, immutable: false)
      }

      try StubFilesystemGuard.atomicWriteFile(rawPlist, to: targetPlistURL, mode: 0o644)
      // Stop macOS <12.0 bootability from clobbering AdminUserRecoveryInfo.plist.
      try mountController.setImmutableFlag(at: targetPlistURL, immutable: true)
      return (targetPlistURL, adminUsers)
    }

    // MARK: - 4. Visibility Transitions (.28/stub.py:130-158)

    /// Verifies that an existing stub System volume has `step2.sh`, `boot.bin`,
    /// `.IAPhysicalMedia*`, and `SystemVersion*.plist`.
    public static func checkExistingStub(systemMount: URL) -> Bool {
      let resources =
        systemMount
        .appendingPathComponent("Finish Installation.app", isDirectory: true)
        .appendingPathComponent("Contents", isDirectory: true)
        .appendingPathComponent("Resources", isDirectory: true)
      let step2 = resources.appendingPathComponent("step2.sh", isDirectory: false)
      let bootObj = resources.appendingPathComponent("boot.bin", isDirectory: false)
      let iapm = systemMount.appendingPathComponent(".IAPhysicalMedia", isDirectory: false)
      let iapmDisabled = systemMount.appendingPathComponent(
        "IAPhysicalMedia-disabled.plist",
        isDirectory: false
      )
      let coreServices =
        systemMount
        .appendingPathComponent("System", isDirectory: true)
        .appendingPathComponent("Library", isDirectory: true)
        .appendingPathComponent("CoreServices", isDirectory: true)
      let sysver = coreServices.appendingPathComponent("SystemVersion.plist", isDirectory: false)
      let sysverDisabled = coreServices.appendingPathComponent(
        "SystemVersion-disabled.plist",
        isDirectory: false
      )

      let fm = FileManager.default
      return fm.fileExists(atPath: step2.path)
        && fm.fileExists(atPath: bootObj.path)
        && (fm.fileExists(atPath: iapm.path) || fm.fileExists(atPath: iapmDisabled.path))
        && (fm.fileExists(atPath: sysver.path) || fm.fileExists(atPath: sysverDisabled.path))
    }

    /// Re-enables `SystemVersion.plist` and APFS `VolBootable` before invoking
    /// `bless` (`.28/stub.py:149-151`).
    public static func prepareForBless(
      systemMount: URL,
      mountController: any StubMountControlling = LiveStubMountController()
    ) throws {
      let coreServices =
        systemMount
        .appendingPathComponent("System", isDirectory: true)
        .appendingPathComponent("Library", isDirectory: true)
        .appendingPathComponent("CoreServices", isDirectory: true)
      let dirFD = try StubFilesystemGuard.openDirectoryFD(
        at: coreServices, requirePrivate0700: false)
      defer { StubFilesystemGuard.closeFD(dirFD) }

      let activeExists = StubFilesystemGuard.entryExistsAt(
        dirFD: dirFD, name: "SystemVersion.plist")
      let disabledExists = StubFilesystemGuard.entryExistsAt(
        dirFD: dirFD, name: "SystemVersion-disabled.plist")
      guard activeExists || disabledExists else {
        throw AppleStubBuilderError.unsafeFilesystemPath(
          "SystemVersion.plist and SystemVersion-disabled.plist are both missing"
        )
      }
      if !activeExists && disabledExists {
        try StubFilesystemGuard.renameRegularAt(
          dirFD: dirFD,
          from: "SystemVersion-disabled.plist",
          to: "SystemVersion.plist"
        )
      }
      try mountController.setAPFSVolumeBootable(mountPath: systemMount, bootable: true)
    }

    /// Hides `SystemVersion.plist`, activates `.IAPhysicalMedia` (`0644`), and
    /// clears APFS `VolBootable` so Boot Picker hands off in-place to paired
    /// 1TR instead of claiming the stub as a normal macOS volume
    /// (`.28/stub.py:153-158`).
    public static func prepareForStep2(
      systemMount: URL,
      mountController: any StubMountControlling = LiveStubMountController()
    ) throws {
      let coreServices =
        systemMount
        .appendingPathComponent("System", isDirectory: true)
        .appendingPathComponent("Library", isDirectory: true)
        .appendingPathComponent("CoreServices", isDirectory: true)
      let csFD = try StubFilesystemGuard.openDirectoryFD(
        at: coreServices, requirePrivate0700: false)
      defer { StubFilesystemGuard.closeFD(csFD) }

      let svActive = StubFilesystemGuard.entryExistsAt(dirFD: csFD, name: "SystemVersion.plist")
      let svDisabled = StubFilesystemGuard.entryExistsAt(
        dirFD: csFD, name: "SystemVersion-disabled.plist")
      guard svActive || svDisabled else {
        throw AppleStubBuilderError.unsafeFilesystemPath(
          "SystemVersion.plist and SystemVersion-disabled.plist are both missing"
        )
      }

      let sysFD = try StubFilesystemGuard.openDirectoryFD(
        at: systemMount, requirePrivate0700: false)
      defer { StubFilesystemGuard.closeFD(sysFD) }

      let iapmActive = StubFilesystemGuard.entryExistsAt(dirFD: sysFD, name: ".IAPhysicalMedia")
      let iapmDisabled = StubFilesystemGuard.entryExistsAt(
        dirFD: sysFD, name: "IAPhysicalMedia-disabled.plist")
      guard iapmActive || iapmDisabled else {
        throw AppleStubBuilderError.unsafeFilesystemPath(
          ".IAPhysicalMedia and IAPhysicalMedia-disabled.plist are both missing"
        )
      }

      if svActive {
        try StubFilesystemGuard.renameRegularAt(
          dirFD: csFD,
          from: "SystemVersion.plist",
          to: "SystemVersion-disabled.plist"
        )
      }
      if !iapmActive && iapmDisabled {
        try StubFilesystemGuard.renameRegularAt(
          dirFD: sysFD,
          from: "IAPhysicalMedia-disabled.plist",
          to: ".IAPhysicalMedia"
        )
      }
      let markerFD = Darwin.openat(sysFD, ".IAPhysicalMedia", O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
      guard markerFD >= 0 else {
        throw AppleStubBuilderError.ioFailed(
          operation: "openat(.IAPhysicalMedia)",
          detail: "errno \(errno)"
        )
      }
      defer { StubFilesystemGuard.closeFD(markerFD) }
      var markerStat = stat()
      guard fstat(markerFD, &markerStat) == 0,
        (markerStat.st_mode & S_IFMT) == S_IFREG
      else {
        throw AppleStubBuilderError.unsafeFilesystemPath(
          ".IAPhysicalMedia is not a regular file"
        )
      }
      guard fchmod(markerFD, 0o644) == 0 else {
        throw AppleStubBuilderError.ioFailed(
          operation: "fchmod(.IAPhysicalMedia)",
          detail: "errno \(errno)"
        )
      }
      try mountController.setAPFSVolumeBootable(mountPath: systemMount, bootable: false)
    }

    // MARK: - 5. STEP2_SCRIPT Rendering (Compiled Ceiling Gated)

    /// Renders Omarchy's hardened Recovery `step2.sh`. Custom Aura boot
    /// arguments (`-nca` + disclosure) are enabled strictly via
    /// `CompiledHardwareCapabilityCeiling.allowsCustomBootArguments(for:)`.
    public static func renderStep2Script(
      host: StubHostIdentity,
      volumeGroupUUID: String,
      prebootVolumeGroupUUID: String,
      machineOwner: String,
      installerTitle: String
    ) throws -> String {
      if !machineOwner.isEmpty {
        guard matches(machineOwner, pattern: #"^[A-Za-z0-9._-]{1,255}$"#) else {
          throw AppleStubBuilderError.step2ConfigurationInvalid(
            "machine owner name is invalid for Recovery setup"
          )
        }
      }
      guard matches(installerTitle, pattern: #"^[A-Za-z0-9 ._()-]{1,64}$"#) else {
        throw AppleStubBuilderError.step2ConfigurationInvalid(
          "installer title is invalid for Recovery setup"
        )
      }
      guard let canonicalVGID = canonicalNonNilUUID(volumeGroupUUID),
        let canonicalPreboot = canonicalNonNilUUID(prebootVolumeGroupUUID)
      else {
        throw AppleStubBuilderError.step2ConfigurationInvalid(
          "volume group or Preboot UUID is invalid for Recovery setup"
        )
      }

      let allowsCustomArgs = CompiledHardwareCapabilityCeiling.allowsCustomBootArguments(
        for: host.deviceIdentifier
      )
      let bootPolicyFlags = allowsCustomArgs ? "-nca" : "-nc"
      let disclosure =
        allowsCustomArgs
        ? #"echo "Custom Aura boot arguments, including USB proxy mode, will be allowed.""#
        : ""

      return
        step2ScriptTemplate
        .replacingOccurrences(of: "##TITLE##", with: installerTitle)
        .replacingOccurrences(of: "##VGID##", with: canonicalVGID)
        .replacingOccurrences(of: "##PREBOOT##", with: canonicalPreboot)
        .replacingOccurrences(of: "##OWNER##", with: machineOwner)
        .replacingOccurrences(of: "##BOOT_POLICY_DISCLOSURE##", with: disclosure)
        .replacingOccurrences(of: "##BOOT_POLICY##", with: bootPolicyFlags)
    }

    // MARK: - 6. FUD Firmware Extraction (.28/stub.py:406-445)

    /// Extracts non-iBoot FUD `.im4p` firmware files declared in `identity`
    /// into `destinationDirectory` with strict archive-path confinement.
    public static func extractFUDFirmware(
      from archive: any StubIPSWArchive,
      identity: StubBuildIdentity,
      into destinationDirectory: URL
    ) throws -> [URL] {
      guard identity.deviceClass.hasSuffix("ap") else {
        return []
      }
      let deviceStem = String(identity.deviceClass.dropLast(2))
      try StubFilesystemGuard.createDirectoryHierarchy(
        under: destinationDirectory,
        components: [deviceStem],
        mode: 0o755
      )
      var copiedPaths = Set<String>()
      var writtenFiles = [URL]()
      let skipKeys: Set<String> = [
        "BaseSystem",
        "OS",
        "Ap,SystemVolumeCanonicalMetadata",
        "StaticTrustCache",
        "SystemVolume",
      ]

      for asset in identity.manifestAssets {
        if skipKeys.contains(asset.manifestKey) { continue }
        guard asset.isFUDFirmware,
          !asset.isLoadedByiBoot,
          !asset.isLoadedByiBootStage1,
          asset.relativePath.hasSuffix(".im4p")
        else {
          continue
        }
        let memberPath = archiveMemberPath(asset.relativePath, isOTA: archive.isOTA)
        let components = try validateArchiveRelativePath(asset.relativePath)
        let extractedURL = components.reduce(destinationDirectory) {
          $0.appendingPathComponent($1, isDirectory: false)
        }
        if copiedPaths.insert(asset.relativePath).inserted {
          try extractArchiveFile(
            from: archive,
            memberPath: memberPath,
            underRoot: destinationDirectory,
            relativeComponents: components,
            mode: 0o644
          )
          writtenFiles.append(extractedURL)
        }
        guard !asset.manifestKey.isEmpty,
          asset.manifestKey.utf8.count <= 128,
          asset.manifestKey != ".",
          asset.manifestKey != "..",
          !asset.manifestKey.contains("/"),
          !asset.manifestKey.contains("\\"),
          !asset.manifestKey.contains("\0"),
          matches(asset.manifestKey, pattern: #"^[A-Za-z0-9._,-]+$"#)
        else {
          throw AppleStubBuilderError.unsafeFilesystemPath(
            "unsafe FUD manifest key: \(asset.manifestKey)"
          )
        }
        let deviceFileName = "\(asset.manifestKey).im4p"
        let deviceFileURL =
          destinationDirectory
          .appendingPathComponent(deviceStem, isDirectory: true)
          .appendingPathComponent(deviceFileName, isDirectory: false)
        // Write a clean regular copy rather than a symlink so downstream
        // symlink-free firmware pipelines never traverse symlinks.
        let bytes = try Data(contentsOf: extractedURL)
        try StubFilesystemGuard.atomicWriteFile(bytes, to: deviceFileURL, mode: 0o644)
      }
      return writtenFiles
    }

    // MARK: - 7. Ownership Receipt (asahi/stub_info.json)

    /// Writes `asahi/stub_info.json` atomically with exact `0600` permissions
    /// and parent directory `fsync`.
    public static func writeOwnershipReceipt(
      _ receipt: AppleStubOwnershipReceipt,
      underRoot rootDirectory: URL
    ) throws -> URL {
      try StubFilesystemGuard.createDirectoryHierarchy(
        under: rootDirectory,
        components: ["asahi"],
        mode: 0o700
      )
      let receiptURL =
        rootDirectory
        .appendingPathComponent("asahi", isDirectory: true)
        .appendingPathComponent("stub_info.json", isDirectory: false)
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
      var data = try encoder.encode(receipt)
      data.append(0x0A)
      try StubFilesystemGuard.atomicWriteFile(data, to: receiptURL, mode: 0o600)
      return receiptURL
    }

    /// Copies tracked installer data files (`BuildManifest.plist`,
    /// `RestoreVersion.plist`, `SystemVersion.plist`,
    /// `AdminUserRecoveryInfo.plist`, `kernelcache.*`) and writes `stub_info.json`
    /// atomically (`0600`) under `rootDirectory/asahi/`.
    public static func collectInstallerData(
      items: [StubInstallerDataItem],
      receipt: AppleStubOwnershipReceipt,
      underRoot rootDirectory: URL
    ) throws -> URL {
      try StubFilesystemGuard.createDirectoryHierarchy(
        under: rootDirectory,
        components: ["asahi"],
        mode: 0o700
      )
      let asahiDir = rootDirectory.appendingPathComponent("asahi", isDirectory: true)
      for item in items {
        guard !item.archiveFileName.isEmpty,
          !item.archiveFileName.contains("/"),
          !item.archiveFileName.contains("\0"),
          item.archiveFileName != ".",
          item.archiveFileName != ".."
        else {
          throw AppleStubBuilderError.unsafeFilesystemPath(
            "invalid installer data filename \(item.archiveFileName)"
          )
        }
        let data = try StubFilesystemGuard.readBoundedRegularFile(
          at: item.sourceURL,
          maximumBytes: 128 * 1_024 * 1_024
        )
        let destination = asahiDir.appendingPathComponent(item.archiveFileName, isDirectory: false)
        try StubFilesystemGuard.atomicWriteFile(data, to: destination, mode: 0o600)
      }
      return try writeOwnershipReceipt(receipt, underRoot: rootDirectory)
    }

    // MARK: - 8. Full End-to-End Stub Construction

    /// Executes the complete Apple Silicon APFS stub construction workflow:
    /// 1. Request, host, IPSW URL/pin, and Step 2 pre-validation.
    /// 2. Initial target & source topology admission + empty-target + source Preboot admin checks.
    /// 3. IPSW opening & `BuildManifest.plist` identity selection.
    /// 4. Second pre-mutation topology admission immediately before APFS changes.
    /// 5. APFS volume-group preparation (`Data` conversion, `System`/`Preboot`/`Recovery` creation)
    ///    with duplicate/multi-role validation and mount resolution.
    /// 6. System, Data, Preboot (Bootability, trustcache, filtered manifest, kernelcache,
    ///    `AdminUserRecoveryInfo.plist` + `SF_IMMUTABLE`), and Recovery (`AppleDecmpfsWriter`
    ///    `arm64eBaseSystem.dmg` + in-process `RestoreImageCore` AEA decryption) population.
    /// 7. `fsctl(APFSIOC_VOL_BOOTABLE)`, Finder custom icon xattr, `Finish Installation.app`
    ///    (`0755` modes), `STEP2_SCRIPT` (ceiling-gated `-nc`/`-nca`), `.IAPhysicalMedia`.
    /// 8. Atomic `0600` `asahi/stub_info.json` ownership receipt publication.
    public func buildStub(_ request: StubBuildRequest) async throws -> AppleStubBuildResult {
      let validated = try validateRequest(request)
      var warnings = [String]()

      // Pre-validate Step 2 config & assets before any network or disk work.
      _ = try Self.renderStep2Script(
        host: request.host,
        volumeGroupUUID: validated.sourceOSVolumeGroupUUID,
        prebootVolumeGroupUUID: validated.sourceOSVolumeGroupUUID,
        machineOwner: request.machineOwner,
        installerTitle: request.installerTitle
      )
      if let assetsDir = request.assetsDirectory {
        try validateAssetsDirectory(assetsDir)
      }

      // Create private 0700 per-run staging directory with guaranteed cleanup.
      let stagingBase = request.stagingParentDirectory ?? FileManager.default.temporaryDirectory
      let runStagingDir = try StubFilesystemGuard.createPrivateTempDirectory(
        under: stagingBase,
        prefix: "omarchy-stub-run-"
      )
      defer { try? FileManager.default.removeItem(at: runStagingDir) }

      // Phase A: Initial target & source admission before touching network/IPSW.
      try Task.checkCancellation()
      _ = try inspectAndAdmitTargetAndSource(request: request, validated: validated)

      // Phase B: Open IPSW/OTA archive and select host BuildIdentity (verifying
      // pinned byte length, BuildManifest SHA-256, and BuildNumber before any
      // disk mutation).
      try Task.checkCancellation()
      let archive = try ipswFetcher.openArchive(
        source: request.ipsw,
        stagingDirectory: runStagingDir,
        expectedPin: request.expectedPin
      )
      try Task.checkCancellation()
      if let expectedPin = request.expectedPin, let actualSize = archive.archiveSizeBytes,
        actualSize != expectedPin.sourceBytes
      {
        throw AppleStubBuilderError.pinnedSourceMismatch(
          build: expectedPin.build,
          detail: "expected \(expectedPin.sourceBytes) bytes, got \(actualSize)"
        )
      }
      let identity = try Self.selectBuildIdentity(
        from: archive,
        host: request.host,
        expectedPin: request.expectedPin
      )
      try Task.checkCancellation()

      // Phase C: Re-verify target & source immediately before APFS mutation.
      let admitted = try inspectAndAdmitTargetAndSource(request: request, validated: validated)

      // Phase D: Prepare APFS volume group (Data, System, Preboot, Recovery) & mount.
      try Task.checkCancellation()
      let mountedStub = try prepareAndMountVolumeGroup(
        targetPartition: admitted.targetPartition,
        containerReference: admitted.targetContainerReference,
        requestedLabel: validated.volumeLabel
      )

      // Phase E: Populate System, Data, Preboot, and Recovery volumes.
      var installerDataItems = [StubInstallerDataItem]()
      let systemVersionPath = Self.archiveMemberPath("SystemVersion.plist", isOTA: archive.isOTA)
      let systemVersionRaw = try archive.readEntry(at: systemVersionPath)
      guard
        var systemVersionDict = try PropertyListSerialization.propertyList(
          from: systemVersionRaw,
          options: [],
          format: nil
        ) as? [String: Any],
        let productVersion = systemVersionDict["ProductVersion"] as? String,
        !productVersion.isEmpty,
        let visibleVersion = systemVersionDict["ProductUserVisibleVersion"] as? String
      else {
        throw AppleStubBuilderError.ipswArchiveError("SystemVersion.plist is invalid")
      }

      // E.1 System volume setup (.28/stub.py:269-291)
      try Self.extractArchiveFile(
        from: archive,
        memberPath: Self.archiveMemberPath("usr/standalone/bootcaches.plist", isOTA: archive.isOTA),
        underRoot: mountedStub.systemMountURL,
        relativeComponents: ["usr", "standalone", "bootcaches.plist"],
        mode: 0o644
      )

      let volumeIconURL = mountedStub.systemMountURL.appendingPathComponent(
        ".VolumeIcon.icns",
        isDirectory: false
      )
      var wroteVolumeIcon = false
      if let assetsDir = request.assetsDirectory {
        let logoBytes = try StubFilesystemGuard.readRelativeRegularFile(
          under: assetsDir,
          components: ["logo.icns"],
          maximumBytes: 16 * 1_024 * 1_024,
          requireTrustedAsset: true
        )
        try StubFilesystemGuard.atomicWriteFile(logoBytes, to: volumeIconURL, mode: 0o644)
        wroteVolumeIcon = true
      } else if let logoData = request.logoIconData {
        try StubFilesystemGuard.atomicWriteFile(logoData, to: volumeIconURL, mode: 0o644)
        wroteVolumeIcon = true
      }

      try StubFilesystemGuard.createDirectoryHierarchy(
        under: mountedStub.systemMountURL,
        components: ["System", "Library", "CoreServices"],
        mode: 0o755
      )
      try Self.extractArchiveFile(
        from: archive,
        memberPath: Self.archiveMemberPath("PlatformSupport.plist", isOTA: archive.isOTA),
        underRoot: mountedStub.systemMountURL,
        relativeComponents: ["System", "Library", "CoreServices", "PlatformSupport.plist"],
        mode: 0o644
      )

      if wroteVolumeIcon {
        do {
          try mountController.setFinderCustomIconFlag(at: mountedStub.systemMountURL)
        } catch {
          warnings.append(
            "Failed to set com.apple.FinderInfo custom icon flag; logo may not appear.")
        }
      }

      try mountController.setAPFSVolumeBootable(
        mountPath: mountedStub.systemMountURL,
        bootable: true
      )

      // E.2 Data volume setup (.28/stub.py:292-296)
      try StubFilesystemGuard.createDirectoryHierarchy(
        under: mountedStub.dataMountURL,
        components: ["private", "var", "db", "dslocal"],
        mode: 0o755
      )

      // E.3 Preboot volume setup (.28/stub.py:297-349)
      try StubFilesystemGuard.createDirectoryHierarchy(
        under: mountedStub.prebootMountURL,
        components: [mountedStub.volumeGroupUUID],
        mode: 0o755
      )
      let pbVGID = mountedStub.prebootMountURL.appendingPathComponent(
        mountedStub.volumeGroupUUID,
        isDirectory: true
      )
      let restoreBundleComponents = try Self.parseRestoreBundlePathComponents(
        identity.restoreBundlePath
      )
      try StubFilesystemGuard.createDirectoryHierarchy(
        under: pbVGID,
        components: restoreBundleComponents,
        mode: 0o755
      )
      let restoreBundleURL = try Self.validateRestoreBundlePath(
        prebootVolumeGroupRoot: pbVGID,
        rawPath: identity.restoreBundlePath,
        requireExists: true
      )

      let filteredManifestURL = restoreBundleURL.appendingPathComponent(
        "BuildManifest.plist",
        isDirectory: false
      )
      try StubFilesystemGuard.atomicWriteFile(
        identity.filteredBuildManifestPlistData,
        to: filteredManifestURL,
        mode: 0o644
      )
      installerDataItems.append(
        StubInstallerDataItem(
          sourceURL: filteredManifestURL, archiveFileName: "BuildManifest.plist")
      )

      try Self.extractArchiveFile(
        from: archive,
        memberPath: systemVersionPath,
        underRoot: restoreBundleURL,
        relativeComponents: ["SystemVersion.plist"],
        mode: 0o644
      )
      try Self.extractArchiveFile(
        from: archive,
        memberPath: Self.archiveMemberPath("RestoreVersion.plist", isOTA: archive.isOTA),
        underRoot: restoreBundleURL,
        relativeComponents: ["RestoreVersion.plist"],
        mode: 0o644
      )
      installerDataItems.append(
        StubInstallerDataItem(
          sourceURL: restoreBundleURL.appendingPathComponent("RestoreVersion.plist"),
          archiveFileName: "RestoreVersion.plist"
        )
      )
      try Self.extractArchiveFile(
        from: archive,
        memberPath: Self.archiveMemberPath("usr/standalone/bootcaches.plist", isOTA: archive.isOTA),
        underRoot: restoreBundleURL,
        relativeComponents: ["usr", "standalone", "bootcaches.plist"],
        mode: 0o644
      )

      try StubFilesystemGuard.createDirectoryHierarchy(
        under: restoreBundleURL,
        components: ["Bootability"],
        mode: 0o755
      )
      try Self.extractArchiveTree(
        from: archive,
        sourcePrefix: Self.archiveMemberPath(
          "BootabilityBundle/Restore/Bootability",
          isOTA: archive.isOTA
        ),
        into: restoreBundleURL.appendingPathComponent("Bootability", isDirectory: true)
      )
      try Self.extractArchiveFile(
        from: archive,
        memberPath: Self.archiveMemberPath(
          "BootabilityBundle/Restore/Firmware/Bootability.dmg.trustcache",
          isOTA: archive.isOTA
        ),
        underRoot: restoreBundleURL,
        relativeComponents: ["Bootability", "Bootability.trustcache"],
        mode: 0o644
      )
      try Self.extractArchiveTree(
        from: archive,
        sourcePrefix: Self.archiveMemberPath(
          "Firmware/Manifests/restore/\(identity.variant)/",
          isOTA: archive.isOTA
        ),
        into: restoreBundleURL,
        optionalIfEmpty: true
      )

      var copiedManifestPaths = Set<String>()
      var kernelcacheURL: URL?
      for asset in identity.manifestAssets {
        if Self.skippedManifestKeys.contains(asset.manifestKey)
          || asset.manifestKey.hasPrefix("Cryptex")
        {
          continue
        }
        guard copiedManifestPaths.insert(asset.relativePath).inserted else {
          continue
        }
        let relComponents = try Self.validateArchiveRelativePath(asset.relativePath)
        try Self.extractArchiveFile(
          from: archive,
          memberPath: Self.archiveMemberPath(asset.relativePath, isOTA: archive.isOTA),
          underRoot: restoreBundleURL,
          relativeComponents: relComponents,
          mode: 0o644
        )
        if asset.relativePath.hasPrefix("kernelcache.") {
          let fileName = relComponents.last ?? asset.relativePath
          let extractedKernelURL = relComponents.reduce(restoreBundleURL) {
            $0.appendingPathComponent($1, isDirectory: false)
          }
          if kernelcacheURL == nil {
            kernelcacheURL = extractedKernelURL
          }
          installerDataItems.append(
            StubInstallerDataItem(sourceURL: extractedKernelURL, archiveFileName: fileName)
          )
        }
      }

      if let fudOutputDirectory = request.fudFirmwareOutputDirectory {
        _ = try Self.extractFUDFirmware(
          from: archive,
          identity: identity,
          into: fudOutputDirectory
        )
      }

      // Copy & lock AdminUserRecoveryInfo.plist into target Preboot.
      let (copiedAdminPlistURL, adminUsers) = try copyAdminUsers(
        sourcePrebootMount: admitted.sourcePrebootMountURL,
        sourceVolumeGroupUUID: admitted.sourceVolumeGroupUUID,
        targetPrebootMount: mountedStub.prebootMountURL,
        targetVolumeGroupUUID: mountedStub.volumeGroupUUID
      )
      installerDataItems.append(
        StubInstallerDataItem(
          sourceURL: copiedAdminPlistURL,
          archiveFileName: "AdminUserRecoveryInfo.plist"
        )
      )

      // macOS <12.0 bootability compatibility symlink on System volume (.28/stub.py:345-348).
      try createSystemRestoreBundleSymlink(
        systemMount: mountedStub.systemMountURL,
        restoreBundleComponents: restoreBundleComponents,
        targetRestoreBundle: restoreBundleURL
      )

      // E.4 Recovery volume setup + APFS decmpfs BaseSystem + AEA decryption (.28/stub.py:350-367)
      try StubFilesystemGuard.createDirectoryHierarchy(
        under: mountedStub.recoveryMountURL,
        components: [mountedStub.volumeGroupUUID, "usr", "standalone", "firmware"],
        mode: 0o755
      )
      let recoveryBaseSystemURL = mountedStub.recoveryMountURL
        .appendingPathComponent(mountedStub.volumeGroupUUID, isDirectory: true)
        .appendingPathComponent("usr", isDirectory: true)
        .appendingPathComponent("standalone", isDirectory: true)
        .appendingPathComponent("firmware", isDirectory: true)
        .appendingPathComponent("arm64eBaseSystem.dmg", isDirectory: false)

      let baseSystemMember = identity.baseSystemPath
      guard let baseSystemInfo = try archive.entryInfo(at: baseSystemMember) else {
        throw AppleStubBuilderError.ipswArchiveError(
          "BaseSystem member \(baseSystemMember) not found in archive"
        )
      }
      // Stream the potentially 500–900 MiB BaseSystem/OTA patch via private 0700
      // temp file so neither IPSW nor OTA ever buffers the full image in RAM.
      let baseSystemTemp = runStagingDir.appendingPathComponent(
        "basesystem-source.dmg",
        isDirectory: false
      )
      try streamMemberToFile(
        archive: archive,
        memberPath: baseSystemMember,
        destination: baseSystemTemp
      )
      defer { try? FileManager.default.removeItem(at: baseSystemTemp) }
      let srcFD = Darwin.open(baseSystemTemp.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
      guard srcFD >= 0 else {
        throw AppleStubBuilderError.ioFailed(
          operation: "open(basesystem_temp)",
          detail: "errno \(errno)"
        )
      }
      defer { StubFilesystemGuard.closeFD(srcFD) }

      func readStagedBaseSystemChunk(_ maxBytes: Int) throws -> Data {
        var buf = [UInt8](repeating: 0, count: maxBytes)
        let count: Int = buf.withUnsafeMutableBytes { raw in
          while true {
            let n = Darwin.read(srcFD, raw.baseAddress, raw.count)
            if n < 0, errno == EINTR { continue }
            return n
          }
        }
        if count < 0 {
          throw AppleStubBuilderError.ioFailed(
            operation: "read(basesystem_temp)",
            detail: "errno \(errno)"
          )
        }
        return count == 0 ? Data() : Data(buf[0..<count])
      }

      if archive.isOTA {
        _ = try AppleDecmpfsWriter.writeRecompressedBXDIFF50Stream(
          to: recoveryBaseSystemURL,
          mode: 0o644,
          readChunk: readStagedBaseSystemChunk
        )
      } else {
        _ = try AppleDecmpfsWriter.writeCompressedStream(
          uncompressedSize: baseSystemInfo.uncompressedSize,
          to: recoveryBaseSystemURL,
          mode: 0o644,
          storagePolicy: .forceResourceFork,
          expectedCRC32: baseSystemInfo.crc32,
          readChunk: readStagedBaseSystemChunk
        )
      }

      // Decrypt macOS 26 AEA Recovery & ExclaveOS images in place via RestoreImageCore.
      try await decryptStubImagesIfNeeded(
        recoveryBaseSystemURL: recoveryBaseSystemURL,
        prebootVolumeGroupRoot: pbVGID,
        restoreBundlePath: identity.restoreBundlePath,
        stagingParent: runStagingDir
      )

      // E.5 Finalize System volume: SystemVersion.plist, Finish Installation.app,
      //     STEP2_SCRIPT, and .IAPhysicalMedia (.28/stub.py:368-396).
      systemVersionDict["ProductUserVisibleVersion"] = "\(visibleVersion) (stub)"
      let stubSystemVersionData = try PropertyListSerialization.data(
        fromPropertyList: systemVersionDict,
        format: .xml,
        options: 0
      )
      let coreServicesURL = mountedStub.systemMountURL
        .appendingPathComponent("System", isDirectory: true)
        .appendingPathComponent("Library", isDirectory: true)
        .appendingPathComponent("CoreServices", isDirectory: true)
      let systemVersionURL = coreServicesURL.appendingPathComponent(
        "SystemVersion.plist",
        isDirectory: false
      )
      try StubFilesystemGuard.atomicWriteFile(
        stubSystemVersionData, to: systemVersionURL, mode: 0o644)
      installerDataItems.append(
        StubInstallerDataItem(
          sourceURL: systemVersionURL,
          archiveFileName: "SystemVersion.plist"
        )
      )
      try? StubFilesystemGuard.unlinkIfRegular(
        at: coreServicesURL.appendingPathComponent("SystemVersion-disabled.plist")
      )

      try stageFinishInstallationApp(
        assetsDirectory: request.assetsDirectory,
        intoSystemMount: mountedStub.systemMountURL
      )

      let resourcesURL = mountedStub.systemMountURL
        .appendingPathComponent("Finish Installation.app", isDirectory: true)
        .appendingPathComponent("Contents", isDirectory: true)
        .appendingPathComponent("Resources", isDirectory: true)
      let step2ScriptURL = resourcesURL.appendingPathComponent("step2.sh", isDirectory: false)
      let bootObjectURL = resourcesURL.appendingPathComponent("boot.bin", isDirectory: false)

      let step2Content = try Self.renderStep2Script(
        host: request.host,
        volumeGroupUUID: mountedStub.volumeGroupUUID,
        prebootVolumeGroupUUID: mountedStub.prebootVolumeUUID,
        machineOwner: request.machineOwner,
        installerTitle: request.installerTitle
      )
      try StubFilesystemGuard.atomicWriteFile(
        Data(step2Content.utf8),
        to: step2ScriptURL,
        mode: 0o755
      )

      let iaPhysicalMediaURL = mountedStub.systemMountURL.appendingPathComponent(
        ".IAPhysicalMedia",
        isDirectory: false
      )
      let iaPhysicalMediaData: Data
      if let assetsDir = request.assetsDirectory {
        iaPhysicalMediaData = try StubFilesystemGuard.readRelativeRegularFile(
          under: assetsDir,
          components: ["step2", "IAPhysicalMedia.plist"],
          maximumBytes: 1_048_576,
          requireTrustedAsset: true
        )
      } else {
        iaPhysicalMediaData = Self.defaultIAPhysicalMediaPlist
      }
      try StubFilesystemGuard.atomicWriteFile(
        iaPhysicalMediaData,
        to: iaPhysicalMediaURL,
        mode: 0o644
      )
      try? StubFilesystemGuard.unlinkIfRegular(
        at: mountedStub.systemMountURL.appendingPathComponent("IAPhysicalMedia-disabled.plist")
      )

      // E.6 Versioned ownership receipt (asahi/stub_info.json)
      var legacySystemVersion = [String: String]()
      for (key, value) in systemVersionDict {
        if let str = value as? String {
          legacySystemVersion[key] = str
        }
      }
      let receipt = AppleStubOwnershipReceipt(
        vgid: mountedStub.volumeGroupUUID,
        systemUUID: mountedStub.systemVolumeUUID,
        dataUUID: mountedStub.dataVolumeUUID,
        prebootUUID: mountedStub.prebootVolumeUUID,
        recoveryUUID: mountedStub.recoveryVolumeUUID,
        systemVolumeUUID: mountedStub.systemVolumeUUID,
        prebootVGID: mountedStub.prebootVolumeUUID,
        bootObjPath: bootObjectURL.path,
        osVersion: productVersion,
        ipswVersion: request.ipsw.version,
        systemVersion: legacySystemVersion.isEmpty ? nil : legacySystemVersion,
        manifestInfo: AppleStubOwnershipReceipt.ManifestSummary(
          buildNumber: identity.buildNumber,
          variant: identity.variant,
          deviceClass: identity.deviceClass,
          boardID: identity.boardID,
          chipID: identity.chipID
        ),
        adminUsers: adminUsers
      )

      let receiptURL: URL?
      if let receiptDirectory = request.receiptDirectory {
        receiptURL = try Self.collectInstallerData(
          items: installerDataItems,
          receipt: receipt,
          underRoot: receiptDirectory
        )
      } else {
        receiptURL = nil
      }

      return AppleStubBuildResult(
        targetPartition: request.targetPartition,
        containerReference: mountedStub.containerReference,
        volumeGroupUUID: mountedStub.volumeGroupUUID,
        systemVolumeIdentifier: mountedStub.systemVolumeIdentifier,
        dataVolumeIdentifier: mountedStub.dataVolumeIdentifier,
        prebootVolumeIdentifier: mountedStub.prebootVolumeIdentifier,
        recoveryVolumeIdentifier: mountedStub.recoveryVolumeIdentifier,
        systemVolumeUUID: mountedStub.systemVolumeUUID,
        dataVolumeUUID: mountedStub.dataVolumeUUID,
        prebootVolumeUUID: mountedStub.prebootVolumeUUID,
        recoveryVolumeUUID: mountedStub.recoveryVolumeUUID,
        systemMountURL: mountedStub.systemMountURL,
        dataMountURL: mountedStub.dataMountURL,
        prebootMountURL: mountedStub.prebootMountURL,
        recoveryMountURL: mountedStub.recoveryMountURL,
        restoreBundleURL: restoreBundleURL,
        bootObjectURL: bootObjectURL,
        step2ScriptURL: step2ScriptURL,
        iaPhysicalMediaURL: iaPhysicalMediaURL,
        volumeIconURL: volumeIconURL,
        recoveryBaseSystemURL: recoveryBaseSystemURL,
        kernelcacheURL: kernelcacheURL,
        selectedIdentity: identity,
        adminUsers: adminUsers,
        installerDataItems: installerDataItems,
        receipt: receipt,
        receiptURL: receiptURL,
        warnings: warnings
      )
    }

    // MARK: - In-Process AEA Decryption (omarchy_stub_worker.py:2259-2339)

    /// Decrypts macOS 26 AEA-encrypted `arm64eBaseSystem.dmg` and any
    /// AEA-encrypted images inside `RestoreBundlePath` using `imageDecryptor`
    /// (defaulting to in-process `RestoreImageCore`), with private `0700`
    /// per-run temp staging and confined atomic replacement.
    public func decryptStubImagesIfNeeded(
      recoveryBaseSystemURL: URL,
      prebootVolumeGroupRoot: URL,
      restoreBundlePath: String,
      stagingParent: URL
    ) async throws {
      guard try Self.isAEAEncryptedFile(at: recoveryBaseSystemURL) else {
        return
      }
      let restoreBundleURL = try Self.validateRestoreBundlePath(
        prebootVolumeGroupRoot: prebootVolumeGroupRoot,
        rawPath: restoreBundlePath,
        requireExists: true
      )
      let decryptTempDir = try StubFilesystemGuard.createPrivateTempDirectory(
        under: stagingParent,
        prefix: "omarchy-decrypted-"
      )
      defer { try? FileManager.default.removeItem(at: decryptTempDir) }

      let baseDigest = try StubFilesystemGuard.sha256File(at: recoveryBaseSystemURL)
      let decryptedBaseURL = decryptTempDir.appendingPathComponent(
        "decrypted-0-\(recoveryBaseSystemURL.lastPathComponent)",
        isDirectory: false
      )
      try await imageDecryptor.decryptAEAImage(
        input: recoveryBaseSystemURL,
        expectedSHA256: baseDigest.hexadecimal,
        output: decryptedBaseURL
      )
      try Self.verifyUDIFKolyTrailer(at: decryptedBaseURL)

      var replacements: [(source: URL, target: URL)] = [
        (decryptedBaseURL, recoveryBaseSystemURL)
      ]

      let restoreFD = try StubFilesystemGuard.openDirectoryFD(
        at: restoreBundleURL,
        requirePrivate0700: false
      )
      defer { StubFilesystemGuard.closeFD(restoreFD) }

      let entries = try StubFilesystemGuard.listDirectoryNames(atFD: restoreFD).sorted()
      var counter = 1
      for entryName in entries {
        var entryStat = stat()
        guard fstatat(restoreFD, entryName, &entryStat, AT_SYMLINK_NOFOLLOW) == 0 else {
          continue
        }
        let fileType = entryStat.st_mode & S_IFMT
        if fileType == S_IFLNK {
          throw AppleStubBuilderError.unsafeRestoreBundlePath(
            "symlink inside RestoreBundlePath: \(entryName)"
          )
        }
        guard fileType == S_IFREG else { continue }
        let entryURL = restoreBundleURL.appendingPathComponent(entryName, isDirectory: false)
        guard try Self.isAEAEncryptedFile(at: entryURL) else { continue }

        let entryDigest = try StubFilesystemGuard.sha256File(at: entryURL)
        let decryptedEntryURL = decryptTempDir.appendingPathComponent(
          "decrypted-\(counter)-\(entryName)",
          isDirectory: false
        )
        try await imageDecryptor.decryptAEAImage(
          input: entryURL,
          expectedSHA256: entryDigest.hexadecimal,
          output: decryptedEntryURL
        )
        replacements.append((decryptedEntryURL, entryURL))
        counter += 1
      }

      for (source, target) in replacements {
        try StubFilesystemGuard.replaceConfinedRegularFile(
          from: source,
          replacing: target,
          mode: 0o644
        )
        try? FileManager.default.removeItem(at: source)
      }
    }

    // MARK: - Private Admission & APFS Volume-Group Helpers

    private struct ValidatedRequest {
      let targetDisk: String
      let expectedPartitionUUID: String
      let sourceOSVolumeGroupUUID: String
      let volumeLabel: String
    }

    private struct AdmittedTopology {
      let targetPartition: String
      let targetPartitionUUID: String
      let targetContainerReference: String
      let targetContainerUUID: String?
      let sourceVolumeGroupUUID: String
      let sourcePrebootMountURL: URL
    }

    private struct MountedStubVolumes {
      let containerReference: String
      let volumeGroupUUID: String
      let systemVolumeIdentifier: String
      let dataVolumeIdentifier: String
      let prebootVolumeIdentifier: String
      let recoveryVolumeIdentifier: String
      let systemVolumeUUID: String
      let dataVolumeUUID: String
      let prebootVolumeUUID: String
      let recoveryVolumeUUID: String
      let systemMountURL: URL
      let dataMountURL: URL
      let prebootMountURL: URL
      let recoveryMountURL: URL
    }

    private func validateRequest(_ request: StubBuildRequest) throws -> ValidatedRequest {
      guard Self.matches(request.targetPartition, pattern: #"^disk[0-9]+s[0-9]+$"#) else {
        throw AppleStubBuilderError.invalidRequest("targetPartition must match disk<N>s<M>")
      }
      guard let splitIndex = request.targetPartition.lastIndex(of: "s") else {
        throw AppleStubBuilderError.invalidRequest("invalid targetPartition")
      }
      let targetDisk = String(request.targetPartition[..<splitIndex])
      if let expectedDisk = request.expectedDisk {
        guard Self.matches(expectedDisk, pattern: #"^disk[0-9]+$"#), expectedDisk == targetDisk
        else {
          throw AppleStubBuilderError.invalidRequest(
            "targetPartition \(request.targetPartition) does not belong to expectedDisk \(expectedDisk)"
          )
        }
      }
      guard let expectedPartitionUUID = Self.canonicalNonNilUUID(request.expectedPartitionUUID)
      else {
        throw AppleStubBuilderError.invalidRequest(
          "expectedPartitionUUID must be a non-nil canonical UUID"
        )
      }
      guard let sourceVGID = Self.canonicalNonNilUUID(request.sourceOSVolumeGroupUUID) else {
        throw AppleStubBuilderError.invalidRequest(
          "sourceOSVolumeGroupUUID must be a non-nil canonical UUID"
        )
      }
      guard Self.matches(request.host.deviceClass, pattern: #"^[a-z][a-z0-9]{1,31}$"#) else {
        throw AppleStubBuilderError.invalidRequest("host.deviceClass is invalid")
      }
      let trimmedLabel = request.volumeLabel.trimmingCharacters(in: .whitespacesAndNewlines)
      guard !trimmedLabel.isEmpty,
        trimmedLabel.count <= 64,
        !trimmedLabel.contains("/"),
        !trimmedLabel.contains("\0")
      else {
        throw AppleStubBuilderError.invalidRequest("volumeLabel is invalid")
      }
      if case .remoteHTTPS(_, let url) = request.ipsw {
        try StubIPSWURLValidator.validateRemoteURL(url)
      }
      return ValidatedRequest(
        targetDisk: targetDisk,
        expectedPartitionUUID: expectedPartitionUUID,
        sourceOSVolumeGroupUUID: sourceVGID,
        volumeLabel: trimmedLabel
      )
    }

    private func inspectAndAdmitTargetAndSource(
      request: StubBuildRequest,
      validated: ValidatedRequest
    ) throws -> AdmittedTopology {
      let listPlistData = try diskRunner.runDiskutilPlist(["list", "-plist"])
      let apfsPlistData = try diskRunner.runDiskutilPlist(["apfs", "list", "-plist"])

      guard
        let listDict = try PropertyListSerialization.propertyList(
          from: listPlistData,
          options: [],
          format: nil
        ) as? [String: Any],
        let allDisks = listDict["AllDisksAndPartitions"] as? [[String: Any]]
      else {
        throw AppleStubBuilderError.diskutilFailed(
          command: "diskutil list -plist",
          detail: "malformed plist"
        )
      }

      guard
        let apfsDict = try PropertyListSerialization.propertyList(
          from: apfsPlistData,
          options: [],
          format: nil
        ) as? [String: Any],
        let containers = apfsDict["Containers"] as? [[String: Any]]
      else {
        throw AppleStubBuilderError.diskutilFailed(
          command: "diskutil apfs list -plist",
          detail: "malformed plist"
        )
      }

      // Find target partition uniquely on targetDisk.
      var targetMatches = [[String: Any]]()
      for disk in allDisks where (disk["DeviceIdentifier"] as? String) == validated.targetDisk {
        if let parts = disk["Partitions"] as? [[String: Any]] {
          for part in parts where (part["DeviceIdentifier"] as? String) == request.targetPartition {
            targetMatches.append(part)
          }
        }
      }
      guard targetMatches.count == 1 else {
        throw AppleStubBuilderError.targetPartitionNotFound(
          "target partition \(request.targetPartition) was not uniquely found on \(validated.targetDisk)"
        )
      }

      let partInfoData = try diskRunner.runDiskutilPlist([
        "info", "-plist", request.targetPartition,
      ])
      guard
        let partInfo = try PropertyListSerialization.propertyList(
          from: partInfoData,
          options: [],
          format: nil
        ) as? [String: Any]
      else {
        throw AppleStubBuilderError.targetPartitionInvalid("malformed diskutil info plist")
      }

      guard (partInfo["Content"] as? String) == "Apple_APFS" else {
        throw AppleStubBuilderError.targetPartitionInvalid(
          "target partition \(request.targetPartition) is not Apple_APFS"
        )
      }
      let observedUUID = ((partInfo["DiskUUID"] as? String) ?? "").uppercased()
      guard observedUUID == validated.expectedPartitionUUID else {
        throw AppleStubBuilderError.targetPartitionUUIDMismatch(
          expected: validated.expectedPartitionUUID,
          actual: observedUUID
        )
      }
      if let expectedOffset = request.expectedOffsetBytes {
        guard let observedOffset = Self.uint64Value(partInfo["PartitionMapPartitionOffset"]),
          observedOffset == expectedOffset
        else {
          throw AppleStubBuilderError.targetPartitionGeometryMismatch(
            "target partition offset does not match expectedOffsetBytes"
          )
        }
      }
      if let expectedSize = request.expectedSizeBytes {
        guard let observedSize = Self.uint64Value(partInfo["Size"]) else {
          throw AppleStubBuilderError.targetPartitionGeometryMismatch(
            "target partition size missing"
          )
        }
        let minSize = UInt64(Double(expectedSize) * 0.95)
        let maxSize = UInt64(Double(expectedSize) * 1.05)
        guard observedSize >= minSize && observedSize <= maxSize else {
          throw AppleStubBuilderError.targetPartitionGeometryMismatch(
            "target partition size \(observedSize) outside 5% tolerance of \(expectedSize)"
          )
        }
      }

      // Resolve target container and source macOS container/Preboot strictly on
      // `validated.targetDisk`. Connected external drives and mounted APFS disk
      // images are skipped so they can neither break `listVolumeGroups` nor
      // duplicate the internal source volume group UUID.
      let targetDiskPrefix = "\(validated.targetDisk)s"
      func isPartitionOnTargetDisk(_ identifier: String) -> Bool {
        guard identifier.hasPrefix(targetDiskPrefix) else { return false }
        let suffix = identifier.dropFirst(targetDiskPrefix.count)
        return !suffix.isEmpty && suffix.allSatisfy { $0.isASCII && $0.isNumber }
      }

      var targetContainer: [String: Any]?
      var targetStores = Set<String>()
      var sourceMatches:
        [(
          containerRef: String, containerUUID: String?, physicalStores: Set<String>,
          prebootDev: String, prebootMount: String?
        )] = []

      for container in containers {
        guard let cRef = container["ContainerReference"] as? String else { continue }
        let cUUID = (container["APFSContainerUUID"] as? String)?.uppercased()
        var stores = Set<String>()
        if let designated = container["DesignatedPhysicalStore"] as? String, !designated.isEmpty {
          stores.insert(designated)
        }
        if let physicalStores = container["PhysicalStores"] as? [[String: Any]] {
          for storeEntry in physicalStores {
            if let devID = storeEntry["DeviceIdentifier"] as? String, !devID.isEmpty {
              stores.insert(devID)
            }
          }
        }
        let containsTarget = stores.contains(request.targetPartition)
        if containsTarget {
          targetContainer = container
          targetStores = stores
        }
        guard containsTarget || stores.contains(where: isPartitionOnTargetDisk) else {
          continue
        }

        let vgData = try diskRunner.runDiskutilPlist([
          "apfs", "listVolumeGroups", cRef, "-plist",
        ])
        let volumeGroups = try Self.parseVolumeGroups(from: vgData)
        let matchingSourceGroups = volumeGroups.filter {
          $0.uuid == validated.sourceOSVolumeGroupUUID
        }
        if !matchingSourceGroups.isEmpty {
          guard matchingSourceGroups.count == 1,
            let matchedVG = matchingSourceGroups.first,
            let sysDev = matchedVG.systemDeviceIdentifier,
            let dataDev = matchedVG.dataDeviceIdentifier
          else {
            throw AppleStubBuilderError.sourceOSInvalid(
              "source macOS volume group \(validated.sourceOSVolumeGroupUUID) lacks unique System/Data members"
            )
          }
          // Multi-macOS containers legitimately carry multiple System+Data VGs
          // sharing one Preboot volume (cf. `.28/osenum.py:144-166`). Require
          // unique Preboot and verify the selected VG's System/Data exist here.
          let volumes = Self.parseContainerVolumes(from: container)
          let byDevice = Dictionary(uniqueKeysWithValues: volumes.map { ($0.deviceIdentifier, $0) })
          guard let sysVol = byDevice[sysDev],
            let dataVol = byDevice[dataDev],
            sysVol.roles == ["System"],
            dataVol.roles == ["Data"]
          else {
            throw AppleStubBuilderError.sourceOSInvalid(
              "source container \(cRef) does not contain VG \(matchedVG.uuid) System/Data member volumes"
            )
          }
          let preboots = volumes.filter { $0.roles.contains("Preboot") }
          guard preboots.count == 1,
            let preboot = preboots.first,
            preboot.roles == ["Preboot"]
          else {
            throw AppleStubBuilderError.sourceOSInvalid(
              "source container \(cRef) must have exactly one Preboot volume"
            )
          }
          sourceMatches.append(
            (cRef, cUUID, stores, preboot.deviceIdentifier, preboot.mountPoint)
          )
        }
      }

      guard let targetContainerDict = targetContainer,
        let targetContainerRef = targetContainerDict["ContainerReference"] as? String
      else {
        throw AppleStubBuilderError.targetPartitionInvalid(
          "target partition \(request.targetPartition) has no APFS container"
        )
      }
      let targetContainerUUID = (targetContainerDict["APFSContainerUUID"] as? String)?.uppercased()

      guard sourceMatches.count == 1 else {
        throw AppleStubBuilderError.sourceOSNotFound(
          "source macOS volume group \(validated.sourceOSVolumeGroupUUID) was not uniquely found"
        )
      }
      let sourceMatch = sourceMatches[0]

      // Disjointness: target MUST NOT be or share a container with source macOS.
      if sourceMatch.physicalStores.contains(request.targetPartition)
        || !sourceMatch.physicalStores.isDisjoint(with: targetStores)
        || sourceMatch.containerRef.uppercased() == targetContainerRef.uppercased()
        || (sourceMatch.containerUUID != nil
          && sourceMatch.containerUUID == targetContainerUUID)
      {
        throw AppleStubBuilderError.targetOverlapsSource(
          "target partition shares an APFS container with the source macOS installation"
        )
      }

      // Empty target verification (omarchy_stub_worker.py:3608-3675).
      // macOS 27.2 may spontaneously create one ungrouped Update-role volume in
      // a fresh APFS container. Accept at most one unroled volume plus at most
      // one ungrouped Update volume; refuse two Update volumes, any grouped
      // Update volume, or any other unexpected volume.
      let targetVolumes = Self.parseContainerVolumes(from: targetContainerDict)
      let targetVGsData = try diskRunner.runDiskutilPlist([
        "apfs", "listVolumeGroups", targetContainerRef, "-plist",
      ])
      let targetVGs = try Self.parseVolumeGroups(from: targetVGsData)
      if !targetVGs.isEmpty {
        throw AppleStubBuilderError.targetPartitionNotEmpty(
          "target APFS container already contains a volume group"
        )
      }
      let unroledTargetVolumes = targetVolumes.filter {
        APFSBareStubVolumeRule.isUnroled($0.roles)
      }
      let updateTargetVolumes = targetVolumes.filter {
        APFSBareStubVolumeRule.isUpdateOnly($0.roles)
      }
      let unexpectedTargetVolumes = targetVolumes.filter {
        !APFSBareStubVolumeRule.isUnroled($0.roles)
          && !APFSBareStubVolumeRule.isUpdateOnly($0.roles)
      }
      if !unexpectedTargetVolumes.isEmpty {
        throw AppleStubBuilderError.targetPartitionNotEmpty(
          "target APFS container already holds role-assigned volumes"
        )
      }
      if updateTargetVolumes.count > 1 {
        throw AppleStubBuilderError.targetPartitionNotEmpty(
          "target APFS container already holds multiple Update volumes"
        )
      }
      if unroledTargetVolumes.count > 1 {
        throw AppleStubBuilderError.targetPartitionNotEmpty(
          "target APFS container already holds multiple volumes"
        )
      }
      for updateVol in updateTargetVolumes {
        try verifyEmptyUngroupedUpdateVolume(
          updateVol,
          sourceOSVolumeGroupUUID: validated.sourceOSVolumeGroupUUID,
          checkUsageCap: true,
          invalidStateOnFailure: false
        )
      }
      for vol in unroledTargetVolumes {
        if !APFSBareStubVolumeRule.isUnroled(vol.roles) {
          throw AppleStubBuilderError.targetPartitionNotEmpty(
            "target APFS container already holds role-assigned volumes"
          )
        }
        if vol.hasMalformedEncryptionMetadata {
          throw AppleStubBuilderError.targetPartitionNotEmpty(
            "target APFS volume encryption metadata is malformed or unverifiable"
          )
        }
        if vol.isFileVault == true || vol.isLocked == true {
          throw AppleStubBuilderError.targetPartitionNotEmpty(
            "target APFS volume is FileVault-protected or locked and cannot be reused as an empty stub"
          )
        }
        guard let used = vol.capacityInUseBytes else {
          throw AppleStubBuilderError.targetPartitionNotEmpty(
            "target APFS volume usage is missing or unverifiable"
          )
        }
        if used > Self.targetEmptyVolumeMaxUsedBytes {
          throw AppleStubBuilderError.targetPartitionNotEmpty(
            "target APFS volume already contains \(used) bytes of data"
          )
        }
        // Real macOS `diskutil apfs list -plist` omits `MountPoint` and
        // `APFSVolumeGroupID`; always query `diskutil info -plist <vol>`.
        let volInfo = try fetchVolumeInfoPlist(vol.deviceIdentifier)
        let observedVGID =
          ((volInfo["APFSVolumeGroupID"] as? String) ?? vol.volumeGroupUUID)?.uppercased()
        if let vg = observedVGID, !vg.isEmpty {
          if vg == validated.sourceOSVolumeGroupUUID {
            throw AppleStubBuilderError.targetOverlapsSource(
              "target APFS volume belongs to source macOS volume group"
            )
          }
          throw AppleStubBuilderError.targetPartitionNotEmpty(
            "target APFS volume already belongs to volume group \(vg)"
          )
        }
        for key in ["Encryption", "FileVault", "Locked"] {
          if let raw = volInfo[key], Self.strictBoolValue(raw) == nil {
            throw AppleStubBuilderError.targetPartitionNotEmpty(
              "target APFS volume encryption metadata is malformed or unverifiable"
            )
          }
        }
        let infoEncrypted = Self.strictBoolValue(volInfo["Encryption"])
        let infoFileVault = Self.strictBoolValue(volInfo["FileVault"])
        let infoLocked = Self.strictBoolValue(volInfo["Locked"])
        if infoFileVault == true || infoLocked == true {
          throw AppleStubBuilderError.targetPartitionNotEmpty(
            "target APFS volume is FileVault-protected or locked"
          )
        }
        let fileVaultExplicitlyFalse = (vol.isFileVault == false) || (infoFileVault == false)
        let lockedExplicitlyFalse = (vol.isLocked == false) || (infoLocked == false)
        guard fileVaultExplicitlyFalse && lockedExplicitlyFalse else {
          throw AppleStubBuilderError.targetPartitionNotEmpty(
            "target APFS volume FileVault or lock state is missing or unverifiable"
          )
        }
        // Apple Silicon sets `Encryption = true` (hardware AES at rest) on
        // every newly created internal APFS volume, with zero cryptographic
        // users. Allow hardware-encrypted or unspecified-encryption empty
        // volumes only when `diskutil apfs listUsers` explicitly reports an
        // empty `Users` array.
        let encryptionExplicitlyFalse = (vol.isEncrypted == false) || (infoEncrypted == false)
        if vol.isEncrypted == true || infoEncrypted == true || !encryptionExplicitlyFalse {
          let usersData: Data
          do {
            usersData = try diskRunner.runDiskutilPlist([
              "apfs", "listUsers", vol.deviceIdentifier, "-plist",
            ])
          } catch {
            throw AppleStubBuilderError.targetPartitionNotEmpty(
              "target APFS volume is encrypted and its cryptographic users could not be verified"
            )
          }
          guard
            let usersDict = try? PropertyListSerialization.propertyList(
              from: usersData,
              options: [],
              format: nil
            ) as? [String: Any],
            let cryptoUsers = usersDict["Users"] as? [[String: Any]]
          else {
            throw AppleStubBuilderError.targetPartitionNotEmpty(
              "target APFS volume is encrypted and its cryptographic users could not be verified"
            )
          }
          if !cryptoUsers.isEmpty {
            throw AppleStubBuilderError.targetPartitionNotEmpty(
              "target APFS volume has cryptographic users and cannot be reused as an empty stub"
            )
          }
        }
        let observedMountPoint = (volInfo["MountPoint"] as? String) ?? vol.mountPoint
        if let mountPoint = observedMountPoint, !mountPoint.isEmpty {
          try inspectMountedTargetVolumeEmpty(
            mountPoint: mountPoint,
            deviceIdentifier: vol.deviceIdentifier,
            requireReadOnlyMountIdentity: false
          )
        } else {
          // Capacity <= 16 MiB alone cannot prove an unmounted volume has no
          // user files. Mount read-only to verify empty contents before any
          // mutating APFS role/volume operation, failing closed if unmountable.
          do {
            try diskRunner.runDiskutilAction([
              "mount", "readOnly", "nobrowse", vol.deviceIdentifier,
            ])
          } catch {
            throw AppleStubBuilderError.targetPartitionNotEmpty(
              "target APFS volume \(vol.deviceIdentifier) is unmounted and could not be mounted read-only to verify empty contents"
            )
          }
          var inspectionError: (any Error)?
          do {
            let mountedInfo = try fetchVolumeInfoPlist(vol.deviceIdentifier)
            guard let mountedPath = mountedInfo["MountPoint"] as? String,
              !mountedPath.isEmpty,
              mountedPath.hasPrefix("/")
            else {
              throw AppleStubBuilderError.targetPartitionNotEmpty(
                "target APFS volume \(vol.deviceIdentifier) has no verifiable MountPoint after read-only mount"
              )
            }
            try inspectMountedTargetVolumeEmpty(
              mountPoint: mountedPath,
              deviceIdentifier: vol.deviceIdentifier,
              requireReadOnlyMountIdentity: true
            )
          } catch {
            inspectionError = error
          }

          // `mpFD` is opened and closed strictly inside
          // `inspectMountedTargetVolumeEmpty` before `diskutil unmount` runs,
          // preventing open-vnode EBUSY failures and preserving unmount errors.
          do {
            try diskRunner.runDiskutilAction(["unmount", vol.deviceIdentifier])
          } catch let unmountError {
            if let inspectionError {
              throw AppleStubBuilderError.targetPartitionNotEmpty(
                "\(inspectionError); additionally failed to unmount temporary read-only mount for \(vol.deviceIdentifier): \(unmountError)"
              )
            }
            throw AppleStubBuilderError.targetPartitionNotEmpty(
              "failed to unmount temporary read-only inspection mount for \(vol.deviceIdentifier): \(unmountError)"
            )
          }
          if let inspectionError {
            throw inspectionError
          }
        }
      }

      // Resolve source Preboot mount via `diskutil info -plist` before mounting.
      let sourcePrebootMountPath: String
      let sourcePrebootInfo = try? fetchVolumeInfoPlist(sourceMatch.prebootDev)
      if let infoMount = sourcePrebootInfo?["MountPoint"] as? String, !infoMount.isEmpty {
        sourcePrebootMountPath = infoMount
      } else if let existingMount = sourceMatch.prebootMount, !existingMount.isEmpty {
        sourcePrebootMountPath = existingMount
      } else {
        sourcePrebootMountPath = try mountVolumeAndResolveMountPoint(sourceMatch.prebootDev)
      }
      let sourcePrebootURL = URL(fileURLWithPath: sourcePrebootMountPath, isDirectory: true)
      _ = try readAndValidateSourceAdminUsers(
        sourcePrebootMount: sourcePrebootURL,
        sourceVolumeGroupUUID: validated.sourceOSVolumeGroupUUID
      )

      return AdmittedTopology(
        targetPartition: request.targetPartition,
        targetPartitionUUID: observedUUID,
        targetContainerReference: targetContainerRef,
        targetContainerUUID: targetContainerUUID,
        sourceVolumeGroupUUID: validated.sourceOSVolumeGroupUUID,
        sourcePrebootMountURL: sourcePrebootURL
      )
    }

    private func prepareAndMountVolumeGroup(
      targetPartition: String,
      containerReference: String,
      requestedLabel: String
    ) throws -> MountedStubVolumes {
      var volumes = try fetchContainerVolumes(containerReference: containerReference)
      var classified = try Self.validateAndClassifyContainerRoles(volumes)

      var label = requestedLabel
      if classified.data == nil {
        if let defaultVol = classified.unroled.first {
          guard classified.unroled.count == 1 else {
            throw AppleStubBuilderError.targetPartitionNotEmpty(
              "target container has multiple unroled volumes"
            )
          }
          try diskRunner.runDiskutilAction([
            "apfs", "changeVolumeRole", defaultVol.deviceIdentifier, "D",
          ])
          try diskRunner.runDiskutilAction([
            "rename", defaultVol.deviceIdentifier, "\(label) - Data",
          ])
        } else {
          try addAPFSVolumeWithReconciliation(
            containerReference: containerReference,
            name: label,
            roleCode: "D",
            expectedRoleName: "Data",
            groupWith: nil
          )
        }
        volumes = try fetchContainerVolumes(containerReference: containerReference)
        classified = try Self.validateAndClassifyContainerRoles(volumes)
      } else if label.hasSuffix(" - Data") {
        label = String(label.dropLast(" - Data".count))
      }

      guard let dataVolume = classified.data else {
        throw AppleStubBuilderError.missingAPFSVolume(role: "Data")
      }

      if classified.system == nil {
        try addAPFSVolumeWithReconciliation(
          containerReference: containerReference,
          name: label,
          roleCode: "S",
          expectedRoleName: "System",
          groupWith: dataVolume.deviceIdentifier
        )
      }
      if classified.preboot == nil {
        try addAPFSVolumeWithReconciliation(
          containerReference: containerReference,
          name: "Preboot",
          roleCode: "B",
          expectedRoleName: "Preboot",
          groupWith: nil
        )
      }
      if classified.recovery == nil {
        try addAPFSVolumeWithReconciliation(
          containerReference: containerReference,
          name: "Recovery",
          roleCode: "R",
          expectedRoleName: "Recovery",
          groupWith: nil
        )
      }

      // Refresh and verify exact volume group readiness (.28/stub.py:98-112).
      volumes = try fetchContainerVolumes(containerReference: containerReference)
      classified = try Self.validateAndClassifyContainerRoles(volumes)
      guard classified.unroled.isEmpty,
        let systemVol = classified.system,
        let finalDataVol = classified.data,
        let prebootVol = classified.preboot,
        let recoveryVol = classified.recovery
      else {
        throw AppleStubBuilderError.invalidVolumeGroupState(
          "stub APFS container is missing System, Data, Preboot, or Recovery volume"
        )
      }

      if let updateVol = classified.update {
        try verifyEmptyUngroupedUpdateVolume(
          updateVol,
          sourceOSVolumeGroupUUID: nil,
          checkUsageCap: false,
          invalidStateOnFailure: true
        )
      }

      let vgData = try diskRunner.runDiskutilPlist([
        "apfs", "listVolumeGroups", containerReference, "-plist",
      ])
      let vgs = try Self.parseVolumeGroups(from: vgData)
      guard vgs.count == 1,
        let vg = vgs.first,
        !vg.hasMalformedMember,
        vg.rawMemberCount == 2,
        vg.systemDeviceIdentifier == systemVol.deviceIdentifier,
        vg.dataDeviceIdentifier == finalDataVol.deviceIdentifier,
        vg.memberDeviceIdentifiers.count == 2,
        Set(vg.memberDeviceIdentifiers)
          == Set([systemVol.deviceIdentifier, finalDataVol.deviceIdentifier])
      else {
        throw AppleStubBuilderError.invalidVolumeGroupState(
          "expected 1 APFS volume group in \(containerReference) binding \(systemVol.deviceIdentifier) and \(finalDataVol.deviceIdentifier)"
        )
      }
      let vgid = vg.uuid

      let prebootMount = try mountVolumeAndResolveMountPoint(prebootVol.deviceIdentifier)
      let recoveryMount = try mountVolumeAndResolveMountPoint(recoveryVol.deviceIdentifier)
      let systemMount = try mountVolumeAndResolveMountPoint(systemVol.deviceIdentifier)
      let dataMount = try mountVolumeAndResolveMountPoint(finalDataVol.deviceIdentifier)

      return MountedStubVolumes(
        containerReference: containerReference,
        volumeGroupUUID: vgid,
        systemVolumeIdentifier: systemVol.deviceIdentifier,
        dataVolumeIdentifier: finalDataVol.deviceIdentifier,
        prebootVolumeIdentifier: prebootVol.deviceIdentifier,
        recoveryVolumeIdentifier: recoveryVol.deviceIdentifier,
        systemVolumeUUID: systemVol.uuid.uppercased(),
        dataVolumeUUID: finalDataVol.uuid.uppercased(),
        prebootVolumeUUID: prebootVol.uuid.uppercased(),
        recoveryVolumeUUID: recoveryVol.uuid.uppercased(),
        systemMountURL: URL(fileURLWithPath: systemMount, isDirectory: true),
        dataMountURL: URL(fileURLWithPath: dataMount, isDirectory: true),
        prebootMountURL: URL(fileURLWithPath: prebootMount, isDirectory: true),
        recoveryMountURL: URL(fileURLWithPath: recoveryMount, isDirectory: true)
      )
    }

    private func addAPFSVolumeWithReconciliation(
      containerReference: String,
      name: String,
      roleCode: String,
      expectedRoleName: String,
      groupWith: String?
    ) throws {
      var args = ["apfs", "addVolume", containerReference, "apfs", name, "-role", roleCode]
      if let groupWith {
        args.append(contentsOf: ["-groupWith", groupWith])
      }
      var needsReconciliation = false
      var originalError: (any Error)?
      do {
        let output = try diskRunner.runDiskutilAction(args)
        if output.contains("Mounting APFS Volume") {
          needsReconciliation = true
        }
      } catch let error as AppleStubBuilderError {
        if case .diskutilFailed(_, let detail) = error, detail.contains("Mounting APFS Volume") {
          needsReconciliation = true
          originalError = error
        } else {
          throw error
        }
      }
      if needsReconciliation {
        let refreshed = try fetchContainerVolumes(containerReference: containerReference)
        let hasExpectedRole = refreshed.contains { $0.roles == [expectedRoleName] }
        guard hasExpectedRole else {
          if let originalError {
            throw originalError
          }
          throw AppleStubBuilderError.diskutilFailed(
            command: "diskutil \(args.joined(separator: " "))",
            detail:
              "addVolume reported Mounting APFS Volume and \(expectedRoleName) volume was not created"
          )
        }
      }
    }

    /// Fail-closed validation for macOS 27.2's spontaneous ungrouped `Update`
    /// volume in a fresh startup container. Enforces ungrouped state, explicit
    /// `FileVault == false && Locked == false`, empty cryptographic users
    /// (`diskutil apfs listUsers`) whenever `Encryption` is true or unspecified,
    /// and (at pre-mutation admission) `CapacityInUse <= 128 MiB`.
    ///
    /// Unlike the unroled target volume, we intentionally do not require the
    /// `Update` volume root directory to match `ignoredEmptyVolumeEntries`:
    /// real macOS `Update` volumes are unmounted and hold Apple update metadata,
    /// so an unroled-style root-entry allowlist would reject valid macOS 27.2
    /// installs. After preparation, the usage check is skipped so macOS
    /// background activity on `Update` cannot fail an already-shrunk install,
    /// while ungrouped, protection, and crypto-user checks still hold.
    private func verifyEmptyUngroupedUpdateVolume(
      _ updateVol: APFSContainerVolumeRecord,
      sourceOSVolumeGroupUUID: String?,
      checkUsageCap: Bool,
      invalidStateOnFailure: Bool
    ) throws {
      func fail(_ message: String) -> AppleStubBuilderError {
        invalidStateOnFailure
          ? .invalidVolumeGroupState(message)
          : .targetPartitionNotEmpty(message)
      }

      if updateVol.hasMalformedEncryptionMetadata {
        throw fail("target APFS Update volume encryption metadata is malformed or unverifiable")
      }
      if updateVol.isFileVault == true || updateVol.isLocked == true {
        throw fail("target APFS Update volume is FileVault-protected or locked")
      }
      let updateInfo = try fetchVolumeInfoPlist(updateVol.deviceIdentifier)
      let observedUpdateVGID =
        ((updateInfo["APFSVolumeGroupID"] as? String) ?? updateVol.volumeGroupUUID)?.uppercased()
      if !APFSBareStubVolumeRule.isUngrouped(observedUpdateVGID), let vg = observedUpdateVGID {
        if let sourceVGID = sourceOSVolumeGroupUUID, vg == sourceVGID {
          throw AppleStubBuilderError.targetOverlapsSource(
            "target APFS Update volume belongs to source macOS volume group"
          )
        }
        throw fail(
          "stub APFS Update volume \(updateVol.deviceIdentifier) already belongs to volume group \(vg)"
        )
      }
      if checkUsageCap {
        guard
          let used = updateVol.capacityInUseBytes ?? Self.uint64Value(updateInfo["CapacityInUse"])
        else {
          throw fail("target APFS Update volume usage is missing or unverifiable")
        }
        if used > Self.targetEmptyUpdateVolumeMaxUsedBytes {
          throw fail("target APFS Update volume already contains \(used) bytes of data")
        }
      }
      for key in ["Encryption", "FileVault", "Locked"] {
        if let raw = updateInfo[key], Self.strictBoolValue(raw) == nil {
          throw fail("target APFS Update volume encryption metadata is malformed or unverifiable")
        }
      }
      let infoEncrypted = Self.strictBoolValue(updateInfo["Encryption"])
      let infoFileVault = Self.strictBoolValue(updateInfo["FileVault"])
      let infoLocked = Self.strictBoolValue(updateInfo["Locked"])
      if infoFileVault == true || infoLocked == true {
        throw fail("target APFS Update volume is FileVault-protected or locked")
      }
      let fileVaultExplicitlyFalse = (updateVol.isFileVault == false) || (infoFileVault == false)
      let lockedExplicitlyFalse = (updateVol.isLocked == false) || (infoLocked == false)
      guard fileVaultExplicitlyFalse && lockedExplicitlyFalse else {
        throw fail("target APFS Update volume FileVault or lock state is missing or unverifiable")
      }
      let encryptionExplicitlyFalse = (updateVol.isEncrypted == false) || (infoEncrypted == false)
      if updateVol.isEncrypted == true || infoEncrypted == true || !encryptionExplicitlyFalse {
        let usersData: Data
        do {
          usersData = try diskRunner.runDiskutilPlist([
            "apfs", "listUsers", updateVol.deviceIdentifier, "-plist",
          ])
        } catch {
          throw fail(
            "target APFS Update volume is encrypted and its cryptographic users could not be verified"
          )
        }
        guard
          let usersDict = try? PropertyListSerialization.propertyList(
            from: usersData,
            options: [],
            format: nil
          ) as? [String: Any],
          let cryptoUsers = usersDict["Users"] as? [[String: Any]]
        else {
          throw fail(
            "target APFS Update volume is encrypted and its cryptographic users could not be verified"
          )
        }
        if !cryptoUsers.isEmpty {
          throw fail(
            "target APFS Update volume has cryptographic users and cannot be admitted in an empty stub"
          )
        }
      }
    }

    private func inspectMountedTargetVolumeEmpty(
      mountPoint: String,
      deviceIdentifier: String,
      requireReadOnlyMountIdentity: Bool
    ) throws {
      let mpURL = URL(fileURLWithPath: mountPoint, isDirectory: true)
      let mpFD = try StubFilesystemGuard.openDirectoryFD(at: mpURL, requirePrivate0700: false)
      defer { StubFilesystemGuard.closeFD(mpFD) }

      if requireReadOnlyMountIdentity {
        let identity = try mountController.statMountedVolumeIdentity(atFD: mpFD)
        let expectedDevice = "/dev/\(deviceIdentifier)"
        let expectedPaths: Set<String> = [
          mpURL.standardizedFileURL.path,
          mpURL.resolvingSymlinksInPath().standardizedFileURL.path,
        ]
        let observedURL = URL(fileURLWithPath: identity.mountPoint, isDirectory: true)
        let observedPaths: Set<String> = [
          observedURL.standardizedFileURL.path,
          observedURL.resolvingSymlinksInPath().standardizedFileURL.path,
        ]
        guard identity.isReadOnly,
          identity.mountedFromDevice == expectedDevice,
          !expectedPaths.isDisjoint(with: observedPaths)
        else {
          throw AppleStubBuilderError.targetPartitionNotEmpty(
            "temporary read-only mount at \(mountPoint) did not verify as read-only \(expectedDevice) (observed device=\(identity.mountedFromDevice), mount=\(identity.mountPoint), readOnly=\(identity.isReadOnly))"
          )
        }
      }

      let entries = Set(try StubFilesystemGuard.listDirectoryNames(atFD: mpFD))
      let unexpected = entries.subtracting(Self.ignoredEmptyVolumeEntries)
      if !unexpected.isEmpty {
        throw AppleStubBuilderError.targetPartitionNotEmpty(
          "target APFS volume mount contains unexpected files: \(unexpected.sorted().joined(separator: ", "))"
        )
      }
    }

    private func fetchVolumeInfoPlist(_ deviceIdentifier: String) throws -> [String: Any] {
      let infoData = try diskRunner.runDiskutilPlist(["info", "-plist", deviceIdentifier])
      guard
        let dict = try PropertyListSerialization.propertyList(
          from: infoData,
          options: [],
          format: nil
        ) as? [String: Any]
      else {
        throw AppleStubBuilderError.diskutilFailed(
          command: "diskutil info -plist \(deviceIdentifier)",
          detail: "malformed plist"
        )
      }
      return dict
    }

    private func fetchContainerVolumes(
      containerReference: String
    ) throws -> [APFSContainerVolumeRecord] {
      let apfsData = try diskRunner.runDiskutilPlist([
        "apfs", "list", containerReference, "-plist",
      ])
      guard
        let dict = try PropertyListSerialization.propertyList(
          from: apfsData,
          options: [],
          format: nil
        ) as? [String: Any],
        let containers = dict["Containers"] as? [[String: Any]],
        let container = containers.first(where: {
          ($0["ContainerReference"] as? String)?.uppercased() == containerReference.uppercased()
        })
      else {
        throw AppleStubBuilderError.diskutilFailed(
          command: "diskutil apfs list \(containerReference) -plist",
          detail: "container not found in plist"
        )
      }
      return Self.parseContainerVolumes(from: container)
    }

    private func mountVolumeAndResolveMountPoint(_ deviceIdentifier: String) throws -> String {
      try diskRunner.runDiskutilAction(["mount", deviceIdentifier])
      let infoData = try diskRunner.runDiskutilPlist(["info", "-plist", deviceIdentifier])
      guard
        let dict = try PropertyListSerialization.propertyList(
          from: infoData,
          options: [],
          format: nil
        ) as? [String: Any],
        let mountPoint = dict["MountPoint"] as? String,
        !mountPoint.isEmpty,
        mountPoint.hasPrefix("/")
      else {
        throw AppleStubBuilderError.invalidVolumeGroupState(
          "volume \(deviceIdentifier) has no valid MountPoint after mount"
        )
      }
      return mountPoint
    }

    private func readAndValidateSourceAdminUsers(
      sourcePrebootMount: URL,
      sourceVolumeGroupUUID: String
    ) throws -> (Data, [String: StubAdminUserRecord]) {
      do {
        try StubFilesystemGuard.rejectNonSystemSymlinkAncestors(
          of: sourcePrebootMount,
          leafMustExist: true
        )
      } catch {
        throw AppleStubBuilderError.sourceOSInvalid("source Preboot path traverses a symlink")
      }
      let plistURL =
        sourcePrebootMount
        .appendingPathComponent(sourceVolumeGroupUUID, isDirectory: true)
        .appendingPathComponent("var", isDirectory: true)
        .appendingPathComponent("db", isDirectory: true)
        .appendingPathComponent("AdminUserRecoveryInfo.plist", isDirectory: false)
      let raw: Data
      do {
        raw = try StubFilesystemGuard.readRelativeRegularFile(
          under: sourcePrebootMount,
          components: [sourceVolumeGroupUUID, "var", "db", "AdminUserRecoveryInfo.plist"],
          maximumBytes: Self.maxAdminUserRecoveryInfoBytes
        )
      } catch {
        throw AppleStubBuilderError.sourceOSInvalid(
          "source macOS AdminUserRecoveryInfo.plist is missing or unreadable at \(plistURL.path)"
        )
      }
      let parsed = try Self.parseAndValidateAdminUserRecoveryInfo(raw)
      return (raw, parsed)
    }

    private func validateAssetsDirectory(_ assetsDir: URL) throws {
      try StubFilesystemGuard.rejectNonSystemSymlinkAncestors(of: assetsDir, leafMustExist: true)
      let rootFD = try StubFilesystemGuard.openDirectoryFD(at: assetsDir, requirePrivate0700: false)
      defer { StubFilesystemGuard.closeFD(rootFD) }
      try StubFilesystemGuard.validateAssetStat(fd: rootFD, label: "assetsDirectory")

      let requiredFiles: [(components: [String], requireExecutable: Bool)] = [
        (["logo.icns"], false),
        (["step2", "IAPhysicalMedia.plist"], false),
        (["step2", "Finish Installation.app", "Contents", "Info.plist"], false),
        (["step2", "Finish Installation.app", "Contents", "MacOS", "step2_launcher.sh"], true),
      ]
      for item in requiredFiles {
        let data = try StubFilesystemGuard.readRelativeRegularFile(
          under: assetsDir,
          components: item.components,
          maximumBytes: 32 * 1_024 * 1_024,
          requireTrustedAsset: true,
          requireOwnerExecutable: item.requireExecutable
        )
        guard !data.isEmpty else {
          throw AppleStubBuilderError.unsafeFilesystemPath(
            "required asset is empty: \(item.components.joined(separator: "/"))"
          )
        }
      }
    }

    private func stageFinishInstallationApp(
      assetsDirectory: URL?,
      intoSystemMount systemMount: URL
    ) throws {
      // Explicit 0755 directory modes regardless of helper umask (0077).
      try StubFilesystemGuard.createDirectoryHierarchy(
        under: systemMount,
        components: ["Finish Installation.app", "Contents", "MacOS"],
        mode: 0o755
      )
      try StubFilesystemGuard.createDirectoryHierarchy(
        under: systemMount,
        components: ["Finish Installation.app", "Contents", "Resources"],
        mode: 0o755
      )

      let infoPlistData: Data
      let launcherData: Data
      if let assetsDir = assetsDirectory {
        infoPlistData = try StubFilesystemGuard.readRelativeRegularFile(
          under: assetsDir,
          components: ["step2", "Finish Installation.app", "Contents", "Info.plist"],
          maximumBytes: 1_048_576,
          requireTrustedAsset: true
        )
        launcherData = try StubFilesystemGuard.readRelativeRegularFile(
          under: assetsDir,
          components: [
            "step2", "Finish Installation.app", "Contents", "MacOS", "step2_launcher.sh",
          ],
          maximumBytes: 1_048_576,
          requireTrustedAsset: true,
          requireOwnerExecutable: true
        )
      } else {
        infoPlistData = Self.defaultFinishInstallationInfoPlist
        launcherData = Self.defaultStep2LauncherScript
      }

      let appContents =
        systemMount
        .appendingPathComponent("Finish Installation.app", isDirectory: true)
        .appendingPathComponent("Contents", isDirectory: true)
      try StubFilesystemGuard.atomicWriteFile(
        infoPlistData,
        to: appContents.appendingPathComponent("Info.plist", isDirectory: false),
        mode: 0o644
      )
      try StubFilesystemGuard.atomicWriteFile(
        launcherData,
        to:
          appContents
          .appendingPathComponent("MacOS", isDirectory: true)
          .appendingPathComponent("step2_launcher.sh", isDirectory: false),
        mode: 0o755
      )
    }

    private func createSystemRestoreBundleSymlink(
      systemMount: URL,
      restoreBundleComponents: [String],
      targetRestoreBundle: URL
    ) throws {
      let parentComponents = Array(restoreBundleComponents.dropLast())
      guard let leafName = restoreBundleComponents.last else {
        throw AppleStubBuilderError.unsafeRestoreBundlePath("empty RestoreBundlePath")
      }
      if !parentComponents.isEmpty {
        try StubFilesystemGuard.createDirectoryHierarchy(
          under: systemMount,
          components: parentComponents,
          mode: 0o755
        )
      }
      let parentURL = parentComponents.reduce(systemMount) {
        $0.appendingPathComponent($1, isDirectory: true)
      }
      let parentFD = try StubFilesystemGuard.openDirectoryFD(
        at: parentURL,
        requirePrivate0700: false
      )
      defer { StubFilesystemGuard.closeFD(parentFD) }

      var existing = stat()
      if fstatat(parentFD, leafName, &existing, AT_SYMLINK_NOFOLLOW) == 0 {
        guard (existing.st_mode & S_IFMT) != S_IFDIR else {
          throw AppleStubBuilderError.unsafeRestoreBundlePath(
            "cannot replace existing directory on System volume with restore bundle symlink"
          )
        }
        guard unlinkat(parentFD, leafName, 0) == 0 else {
          throw AppleStubBuilderError.ioFailed(
            operation: "unlinkat(system_restore_bundle)",
            detail: "errno \(errno)"
          )
        }
      }
      guard symlinkat(targetRestoreBundle.path, parentFD, leafName) == 0 else {
        throw AppleStubBuilderError.ioFailed(
          operation: "symlinkat(system_restore_bundle)",
          detail: "errno \(errno)"
        )
      }
    }

    private func streamMemberToFile(
      archive: any StubIPSWArchive,
      memberPath: String,
      destination: URL
    ) throws {
      let fd = Darwin.open(
        destination.path,
        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
        0o600
      )
      guard fd >= 0 else {
        throw AppleStubBuilderError.ioFailed(
          operation: "open(basesystem_stage)",
          detail: "errno \(errno)"
        )
      }
      defer { StubFilesystemGuard.closeFD(fd) }
      try archive.streamEntry(at: memberPath, chunkSize: 1_048_576) { chunk in
        try StubFilesystemGuard.writeAll(fd: fd, data: chunk, operation: "write(basesystem_stage)")
      }
      try StubFilesystemGuard.fsyncFD(fd, operation: "fsync(basesystem_stage)")
    }

    // MARK: - Archive Extraction Helpers

    private static func validateArchiveRelativePath(_ path: String) throws -> [String] {
      guard !path.isEmpty,
        !path.hasPrefix("/"),
        !path.contains("\\"),
        !path.contains("\0"),
        path.utf8.allSatisfy({ $0 >= 0x20 && $0 != 0x7F })
      else {
        throw AppleStubBuilderError.unsafeFilesystemPath("invalid archive path: \(path)")
      }
      let parts = path.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
      guard !parts.contains(".."), !parts.contains("."), !parts.contains("") else {
        throw AppleStubBuilderError.unsafeFilesystemPath("unsafe archive path components: \(path)")
      }
      return parts
    }

    private static func extractArchiveFile(
      from archive: any StubIPSWArchive,
      memberPath: String,
      underRoot root: URL,
      relativeComponents: [String],
      mode: mode_t
    ) throws {
      guard let fileName = relativeComponents.last else {
        throw AppleStubBuilderError.unsafeFilesystemPath("empty extraction path")
      }
      let parentComponents = Array(relativeComponents.dropLast())
      if !parentComponents.isEmpty {
        try StubFilesystemGuard.createDirectoryHierarchy(
          under: root,
          components: parentComponents,
          mode: 0o755
        )
      }
      let parentURL = parentComponents.reduce(root) {
        $0.appendingPathComponent($1, isDirectory: true)
      }
      try StubFilesystemGuard.atomicWriteStream(
        to: parentURL.appendingPathComponent(fileName, isDirectory: false),
        mode: mode
      ) { fd in
        try archive.streamEntry(at: memberPath, chunkSize: 1_048_576) { chunk in
          try StubFilesystemGuard.writeAll(
            fd: fd,
            data: chunk,
            operation: "write(archive_extract)"
          )
        }
      }
    }

    private static func extractArchiveTree(
      from archive: any StubIPSWArchive,
      sourcePrefix: String,
      into destinationRoot: URL,
      optionalIfEmpty: Bool = false
    ) throws {
      let prefix = sourcePrefix.hasSuffix("/") ? sourcePrefix : sourcePrefix + "/"
      let allPaths = try archive.listEntryPaths().sorted()
      let matching = allPaths.filter { $0.hasPrefix(prefix) }
      if matching.isEmpty {
        if optionalIfEmpty {
          return
        }
        throw AppleStubBuilderError.ipswArchiveError(
          "mandatory archive tree is missing or empty: \(sourcePrefix)"
        )
      }
      let destParent = destinationRoot.deletingLastPathComponent()
      let destLeaf = destinationRoot.lastPathComponent
      try StubFilesystemGuard.createDirectoryHierarchy(
        under: destParent,
        components: [destLeaf],
        mode: 0o755
      )
      var extractedFileCount = 0
      for member in matching {
        let subpath = String(member.dropFirst(prefix.count))
        if subpath.isEmpty { continue }
        guard let info = try archive.entryInfo(at: member) else { continue }
        let trimmed = subpath.hasSuffix("/") ? String(subpath.dropLast()) : subpath
        if trimmed.isEmpty { continue }
        let components = try validateArchiveRelativePath(trimmed)

        if info.isDirectory {
          try StubFilesystemGuard.createDirectoryHierarchy(
            under: destinationRoot,
            components: components,
            mode: 0o755
          )
        } else if info.isSymbolicLink {
          let linkBytes = try archive.readEntry(at: member)
          guard let linkTarget = String(data: linkBytes, encoding: .utf8),
            !linkTarget.isEmpty,
            !linkTarget.hasPrefix("/"),
            !linkTarget.contains("\\"),
            !linkTarget.contains("\0")
          else {
            throw AppleStubBuilderError.unsafeFilesystemPath(
              "unsafe archive symlink target in \(member)"
            )
          }
          // Verify relative symlink stays confined inside destinationRoot.
          let parentRel = components.dropLast()
          var stack = Array(parentRel)
          for comp in linkTarget.split(separator: "/", omittingEmptySubsequences: false) {
            if comp.isEmpty || comp == "." { continue }
            if comp == ".." {
              guard !stack.isEmpty else {
                throw AppleStubBuilderError.unsafeFilesystemPath(
                  "escaping archive symlink in \(member)"
                )
              }
              stack.removeLast()
            } else {
              stack.append(String(comp))
            }
          }
          let parentComponents = Array(parentRel)
          if !parentComponents.isEmpty {
            try StubFilesystemGuard.createDirectoryHierarchy(
              under: destinationRoot,
              components: parentComponents,
              mode: 0o755
            )
          }
          let parentURL = parentComponents.reduce(destinationRoot) {
            $0.appendingPathComponent($1, isDirectory: true)
          }
          let parentFD = try StubFilesystemGuard.openDirectoryFD(
            at: parentURL,
            requirePrivate0700: false
          )
          defer { StubFilesystemGuard.closeFD(parentFD) }
          let leafName = components.last!
          var st = stat()
          if fstatat(parentFD, leafName, &st, AT_SYMLINK_NOFOLLOW) == 0 {
            _ = unlinkat(parentFD, leafName, 0)
          }
          guard symlinkat(linkTarget, parentFD, leafName) == 0 else {
            throw AppleStubBuilderError.ioFailed(
              operation: "symlinkat(archive_tree)",
              detail: "errno \(errno)"
            )
          }
        } else {
          try extractArchiveFile(
            from: archive,
            memberPath: member,
            underRoot: destinationRoot,
            relativeComponents: components,
            mode: 0o644
          )
          extractedFileCount += 1
        }
      }
      if !optionalIfEmpty && extractedFileCount == 0 {
        throw AppleStubBuilderError.ipswArchiveError(
          "mandatory archive tree contains no files: \(sourcePrefix)"
        )
      }
    }

    // MARK: - Static Parsing & Inspection Utilities

    private struct ParsedAPFSVolumeGroup {
      let uuid: String
      let systemDeviceIdentifier: String?
      let dataDeviceIdentifier: String?
      let memberDeviceIdentifiers: [String]
      let rawMemberCount: Int
      let hasMalformedMember: Bool
    }

    private static func strictBoolValue(_ raw: Any?) -> Bool? {
      guard let number = raw as? NSNumber,
        CFGetTypeID(number) == CFBooleanGetTypeID()
      else {
        return nil
      }
      return number.boolValue
    }

    private static func parseContainerVolumes(
      from container: [String: Any]
    ) -> [APFSContainerVolumeRecord] {
      guard let rawVolumes = container["Volumes"] as? [[String: Any]] else {
        return []
      }
      return rawVolumes.compactMap { vol in
        guard let devID = vol["DeviceIdentifier"] as? String else { return nil }
        let uuid = (vol["APFSVolumeUUID"] as? String) ?? ""
        let name = (vol["Name"] as? String) ?? ""
        let roles = (vol["Roles"] as? [String]) ?? []
        let used = uint64Value(vol["CapacityInUse"])
        let mount = vol["MountPoint"] as? String
        let vgUUID = vol["APFSVolumeGroupID"] as? String
        let hasMalformedEncryptionMetadata = ["Encryption", "FileVault", "Locked"].contains { key in
          if let raw = vol[key] {
            return strictBoolValue(raw) == nil
          }
          return false
        }
        let encrypted = strictBoolValue(vol["Encryption"])
        let fileVault = strictBoolValue(vol["FileVault"])
        let locked = strictBoolValue(vol["Locked"])
        return APFSContainerVolumeRecord(
          deviceIdentifier: devID,
          uuid: uuid,
          name: name,
          roles: roles,
          capacityInUseBytes: used,
          mountPoint: mount,
          volumeGroupUUID: vgUUID,
          isEncrypted: encrypted,
          isFileVault: fileVault,
          isLocked: locked,
          hasMalformedEncryptionMetadata: hasMalformedEncryptionMetadata
        )
      }
    }

    private static func parseVolumeGroups(from plistData: Data) throws -> [ParsedAPFSVolumeGroup] {
      guard
        let dict = try PropertyListSerialization.propertyList(
          from: plistData,
          options: [],
          format: nil
        ) as? [String: Any],
        let containers = dict["Containers"] as? [[String: Any]]
      else {
        return []
      }
      var result = [ParsedAPFSVolumeGroup]()
      for container in containers {
        guard let groups = container["VolumeGroups"] as? [[String: Any]] else { continue }
        for group in groups {
          guard let rawUUID = group["APFSVolumeGroupUUID"] as? String,
            let canonical = canonicalNonNilUUID(rawUUID)
          else {
            continue
          }
          let rawMembers = group["Volumes"] as? [Any]
          let members = rawMembers?.compactMap { $0 as? [String: Any] } ?? []
          let rawMemberCount = rawMembers?.count ?? 0
          let systemDevs = members.compactMap { entry -> String? in
            guard (entry["Role"] as? String) == "System",
              let dev = entry["DeviceIdentifier"] as? String, !dev.isEmpty
            else {
              return nil
            }
            return dev
          }
          let dataDevs = members.compactMap { entry -> String? in
            guard (entry["Role"] as? String) == "Data",
              let dev = entry["DeviceIdentifier"] as? String, !dev.isEmpty
            else {
              return nil
            }
            return dev
          }
          let memberDevs = members.compactMap { entry -> String? in
            guard let dev = entry["DeviceIdentifier"] as? String, !dev.isEmpty else {
              return nil
            }
            return dev
          }
          let hasMalformedMember =
            (rawMembers == nil) || (members.count != rawMemberCount)
            || (memberDevs.count != rawMemberCount)
          result.append(
            ParsedAPFSVolumeGroup(
              uuid: canonical,
              systemDeviceIdentifier: systemDevs.count == 1 ? systemDevs[0] : nil,
              dataDeviceIdentifier: dataDevs.count == 1 ? dataDevs[0] : nil,
              memberDeviceIdentifiers: memberDevs,
              rawMemberCount: rawMemberCount,
              hasMalformedMember: hasMalformedMember
            )
          )
        }
      }
      return result
    }

    private static func isAEAEncryptedFile(at url: URL) throws -> Bool {
      let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
      guard fd >= 0 else {
        throw AppleStubBuilderError.ioFailed(
          operation: "open(aea_check)",
          detail: "errno \(errno)"
        )
      }
      defer { StubFilesystemGuard.closeFD(fd) }
      var st = stat()
      guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else {
        throw AppleStubBuilderError.unsafeFilesystemPath(
          "expected regular image file at \(url.path)"
        )
      }
      var header = [UInt8](repeating: 0, count: 4)
      let count = header.withUnsafeMutableBytes { raw in
        Darwin.read(fd, raw.baseAddress, 4)
      }
      return count == 4 && Data(header) == aeaMagic
    }

    private static func verifyUDIFKolyTrailer(at url: URL) throws {
      let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
      guard fd >= 0 else {
        throw AppleStubBuilderError.invalidRecoveryDiskImage(
          "cannot open decrypted recovery image"
        )
      }
      defer { StubFilesystemGuard.closeFD(fd) }
      var st = stat()
      guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_size >= 512 else {
        throw AppleStubBuilderError.invalidRecoveryDiskImage(
          "decrypted recovery image is too small to contain a UDIF koly trailer"
        )
      }
      var trailer = [UInt8](repeating: 0, count: 4)
      let n = trailer.withUnsafeMutableBytes { raw in
        Darwin.pread(fd, raw.baseAddress, 4, st.st_size - 512)
      }
      guard n == 4, Data(trailer) == udifKolyMagic else {
        throw AppleStubBuilderError.invalidRecoveryDiskImage(
          "decrypted recovery image lacks Apple UDIF koly trailer"
        )
      }
    }

    private static func uint64Value(_ raw: Any?) -> UInt64? {
      guard let number = raw as? NSNumber,
        CFGetTypeID(number as CFTypeRef) != CFBooleanGetTypeID(),
        !CFNumberIsFloatType(number)
      else {
        return nil
      }
      let signed = number.int64Value
      guard signed >= 0 else { return nil }
      return UInt64(signed)
    }

    private static func canonicalNonNilUUID(_ raw: String) -> String? {
      guard
        matches(
          raw,
          pattern: #"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$"#
        )
      else {
        return nil
      }
      let upper = raw.uppercased()
      guard upper != "00000000-0000-0000-0000-000000000000" else {
        return nil
      }
      return upper
    }

    private static func matches(_ text: String, pattern: String) -> Bool {
      text.range(of: pattern, options: .regularExpression) != nil
    }
  }

  // MARK: - Symlink-Safe Descriptor Filesystem Guard

  internal enum StubFilesystemGuard {
    private static let allowedSystemSymlinks: [String: String] = [
      "/var": "private/var",
      "/tmp": "private/tmp",
      "/etc": "private/etc",
    ]

    static func closeFD(_ fd: Int32) {
      while Darwin.close(fd) < 0 && errno == EINTR {}
    }

    /// Closes `fd` once and throws on non-`EINTR` errors. Never retries after
    /// `EINTR`: on Darwin/POSIX the descriptor may already be closed and
    /// reassigned to another thread, so `EINTR` is treated as closed.
    static func closeFDChecked(
      _ fd: Int32,
      operation: String,
      closeFile: (Int32) -> Int32 = { Darwin.close($0) }
    ) throws {
      if closeFile(fd) < 0 && errno != EINTR {
        throw AppleStubBuilderError.ioFailed(operation: operation, detail: "errno \(errno)")
      }
    }

    static func fsyncFD(_ fd: Int32, operation: String) throws {
      while Darwin.fsync(fd) < 0 {
        if errno == EINTR { continue }
        throw AppleStubBuilderError.ioFailed(operation: operation, detail: "errno \(errno)")
      }
    }

    static func writeAll(fd: Int32, data: Data, operation: String) throws {
      try data.withUnsafeBytes { raw in
        var offset = 0
        while offset < raw.count {
          let n = Darwin.write(
            fd,
            raw.baseAddress!.advanced(by: offset),
            raw.count - offset
          )
          if n < 0 {
            if errno == EINTR { continue }
            throw AppleStubBuilderError.ioFailed(operation: operation, detail: "errno \(errno)")
          }
          guard n > 0 else {
            throw AppleStubBuilderError.ioFailed(operation: operation, detail: "short write")
          }
          offset += n
        }
      }
    }

    static func rejectNonSystemSymlinkAncestors(
      of url: URL,
      leafMustExist: Bool
    ) throws {
      let path = url.path
      guard path.hasPrefix("/") else {
        throw AppleStubBuilderError.unsafeFilesystemPath("path must be absolute: \(path)")
      }
      let components = path.split(separator: "/").map(String.init)
      var current = ""
      for (idx, part) in components.enumerated() {
        if part == "." || part.isEmpty { continue }
        if part == ".." {
          throw AppleStubBuilderError.unsafeFilesystemPath("path traversal forbidden: \(path)")
        }
        current += "/\(part)"
        let isLeaf = idx == components.count - 1
        var st = stat()
        if lstat(current, &st) != 0 {
          if errno == ENOENT && isLeaf && !leafMustExist {
            return
          }
          throw AppleStubBuilderError.unsafeFilesystemPath("path does not exist: \(current)")
        }
        if (st.st_mode & S_IFMT) == S_IFLNK {
          if isLeaf {
            throw AppleStubBuilderError.unsafeFilesystemPath("symlink rejected at \(current)")
          }
          guard let expectedTarget = allowedSystemSymlinks[current],
            let actualTarget = try? FileManager.default.destinationOfSymbolicLink(atPath: current),
            actualTarget == expectedTarget
          else {
            throw AppleStubBuilderError.unsafeFilesystemPath(
              "path traverses non-system symlink at \(current)"
            )
          }
        }
      }
    }

    static func openDirectoryFD(at url: URL, requirePrivate0700: Bool) throws -> Int32 {
      let fd = Darwin.open(url.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      guard fd >= 0 else {
        throw AppleStubBuilderError.unsafeFilesystemPath(
          "cannot open directory \(url.path) (errno \(errno))"
        )
      }
      var st = stat()
      guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR else {
        closeFD(fd)
        throw AppleStubBuilderError.unsafeFilesystemPath("not a directory: \(url.path)")
      }
      if requirePrivate0700 {
        guard st.st_uid == geteuid(), (st.st_mode & 0o7777) == 0o700 else {
          closeFD(fd)
          throw AppleStubBuilderError.unsafeFilesystemPath(
            "directory \(url.path) must be owned by current user with exact 0700 permissions"
          )
        }
      }
      return fd
    }

    static func openRegularReadOnlyAt(parentFD: Int32, name: String) throws -> Int32 {
      let fd = openat(parentFD, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
      guard fd >= 0 else {
        throw AppleStubBuilderError.unsafeFilesystemPath(
          "cannot open regular file \(name) safely (errno \(errno))"
        )
      }
      var st = stat()
      guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else {
        closeFD(fd)
        throw AppleStubBuilderError.unsafeFilesystemPath("expected regular file: \(name)")
      }
      return fd
    }

    static func validateAssetStat(fd: Int32, label: String) throws {
      var st = stat()
      guard fstat(fd, &st) == 0 else {
        throw AppleStubBuilderError.unsafeFilesystemPath("cannot stat asset \(label)")
      }
      guard st.st_uid == 0 || st.st_uid == geteuid() else {
        throw AppleStubBuilderError.unsafeFilesystemPath("untrusted owner on \(label)")
      }
      guard (st.st_mode & 0o022) == 0 else {
        throw AppleStubBuilderError.unsafeFilesystemPath("group/world writable asset \(label)")
      }
      guard (st.st_mode & 0o6000) == 0 else {
        throw AppleStubBuilderError.unsafeFilesystemPath("setuid/setgid bit forbidden on \(label)")
      }
    }

    static func createPrivateTempDirectory(under parent: URL, prefix: String) throws -> URL {
      var template = Array(
        parent.appendingPathComponent("\(prefix)XXXXXX").path.utf8CString
      )
      let made = template.withUnsafeMutableBufferPointer { mkdtemp($0.baseAddress!) }
      guard made != nil else {
        throw AppleStubBuilderError.ioFailed(
          operation: "mkdtemp",
          detail: "errno \(errno)"
        )
      }
      let path = String(decoding: template.dropLast().map { UInt8(bitPattern: $0) }, as: UTF8.self)
      guard chmod(path, 0o700) == 0 else {
        try? FileManager.default.removeItem(atPath: path)
        throw AppleStubBuilderError.ioFailed(
          operation: "chmod(0700)",
          detail: "errno \(errno)"
        )
      }
      return URL(fileURLWithPath: path, isDirectory: true)
    }

    static func createDirectoryHierarchy(
      under root: URL,
      components: [String],
      mode: mode_t
    ) throws {
      var currentFD = try openDirectoryFD(at: root, requirePrivate0700: false)
      defer { closeFD(currentFD) }

      for component in components {
        guard !component.isEmpty,
          component != ".",
          component != "..",
          !component.contains("/"),
          !component.contains("\0")
        else {
          throw AppleStubBuilderError.unsafeFilesystemPath(
            "invalid directory component \(component)"
          )
        }
        if mkdirat(currentFD, component, mode) != 0, errno != EEXIST {
          throw AppleStubBuilderError.ioFailed(
            operation: "mkdirat(\(component))",
            detail: "errno \(errno)"
          )
        }
        let nextFD = openat(
          currentFD,
          component,
          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
        )
        guard nextFD >= 0 else {
          throw AppleStubBuilderError.unsafeFilesystemPath(
            "directory component \(component) is symlinked or unreadable"
          )
        }
        // Explicitly set directory mode so restrictive helper umask (0077)
        // never produces 0700 directories inside stub System/Preboot/Recovery.
        guard fchmod(nextFD, mode) == 0 else {
          let err = errno
          closeFD(nextFD)
          throw AppleStubBuilderError.ioFailed(
            operation: "fchmod(dir:\(component))",
            detail: "errno \(err)"
          )
        }
        closeFD(currentFD)
        currentFD = nextFD
      }
    }

    static func atomicWriteFile(_ data: Data, to destination: URL, mode: mode_t) throws {
      try atomicWriteStream(to: destination, mode: mode) { fd in
        try writeAll(fd: fd, data: data, operation: "write(atomic_temp)")
      }
    }

    static func atomicWriteStream(
      to destination: URL,
      mode: mode_t,
      closeFile: (Int32) -> Int32 = { Darwin.close($0) },
      write: (Int32) throws -> Void
    ) throws {
      let standardized = destination.standardizedFileURL
      let fileName = standardized.lastPathComponent
      guard !fileName.isEmpty, fileName != ".", fileName != "..", !fileName.contains("/") else {
        throw AppleStubBuilderError.unsafeFilesystemPath("invalid target file \(destination.path)")
      }
      let parentURL = standardized.deletingLastPathComponent()
      let parentFD = try openDirectoryFD(at: parentURL, requirePrivate0700: false)
      defer { closeFD(parentFD) }

      var targetStat = stat()
      if fstatat(parentFD, fileName, &targetStat, AT_SYMLINK_NOFOLLOW) == 0,
        (targetStat.st_mode & S_IFMT) != S_IFREG
      {
        throw AppleStubBuilderError.unsafeFilesystemPath(
          "refusing to overwrite non-regular entry at \(destination.path)"
        )
      }

      let tempName = ".\(fileName).\(UUID().uuidString.lowercased()).tmp"
      let fd = openat(
        parentFD,
        tempName,
        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
        0o600
      )
      guard fd >= 0 else {
        throw AppleStubBuilderError.ioFailed(
          operation: "openat(atomic_temp)",
          detail: "errno \(errno)"
        )
      }
      var closed = false
      var published = false
      defer {
        if !closed { closeFD(fd) }
        if !published { _ = unlinkat(parentFD, tempName, 0) }
      }

      try write(fd)
      guard fchmod(fd, mode) == 0 else {
        throw AppleStubBuilderError.ioFailed(operation: "fchmod", detail: "errno \(errno)")
      }
      try fsyncFD(fd, operation: "fsync(atomic_temp)")
      closed = true
      try closeFDChecked(fd, operation: "close(atomic_temp)", closeFile: closeFile)

      guard renameat(parentFD, tempName, parentFD, fileName) == 0 else {
        throw AppleStubBuilderError.ioFailed(operation: "renameat", detail: "errno \(errno)")
      }
      published = true
      try fsyncFD(parentFD, operation: "fsync(parent)")
    }

    /// Replaces a confined regular file atomically, falling back to
    /// unlink-first ONLY on pre-replace `ENOSPC` (never on post-replace `fsync`),
    /// matching `omarchy_stub_worker.py:2201-2245`.
    static func replaceConfinedRegularFile(
      from source: URL,
      replacing target: URL,
      mode: mode_t,
      closeFile: (Int32) -> Int32 = { Darwin.close($0) }
    ) throws {
      let parentURL = target.deletingLastPathComponent()
      let targetName = target.lastPathComponent
      let parentFD = try openDirectoryFD(at: parentURL, requirePrivate0700: false)
      defer { closeFD(parentFD) }

      var targetStat = stat()
      guard fstatat(parentFD, targetName, &targetStat, AT_SYMLINK_NOFOLLOW) == 0,
        (targetStat.st_mode & S_IFMT) == S_IFREG
      else {
        throw AppleStubBuilderError.unsafeFilesystemPath(
          "refusing to replace missing or non-regular image at \(target.path)"
        )
      }

      func stageTemp() throws -> String {
        let srcFD = Darwin.open(source.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard srcFD >= 0 else {
          throw AppleStubBuilderError.ioFailed(
            operation: "open(replace_src)", detail: "errno \(errno)")
        }
        defer { closeFD(srcFD) }

        let tempName = ".omarchy-replace-\(UUID().uuidString.lowercased())"
        let dstFD = openat(
          parentFD,
          tempName,
          O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
          0o600
        )
        guard dstFD >= 0 else {
          let err = errno
          throw POSIXErrorCodeWrapper(code: err, operation: "openat(replace_tmp)")
        }
        var closed = false
        var staged = false
        defer {
          if !closed { closeFD(dstFD) }
          if !staged { _ = unlinkat(parentFD, tempName, 0) }
        }

        var buf = [UInt8](repeating: 0, count: 1_048_576)
        while true {
          let count: Int = buf.withUnsafeMutableBytes { raw in
            while true {
              let n = Darwin.read(srcFD, raw.baseAddress, raw.count)
              if n < 0, errno == EINTR { continue }
              return n
            }
          }
          if count < 0 {
            throw POSIXErrorCodeWrapper(code: errno, operation: "read(replace_src)")
          }
          if count == 0 { break }
          var offset = 0
          while offset < count {
            let written = buf.withUnsafeBytes { raw in
              Darwin.write(dstFD, raw.baseAddress!.advanced(by: offset), count - offset)
            }
            if written < 0 {
              if errno == EINTR { continue }
              throw POSIXErrorCodeWrapper(code: errno, operation: "write(replace_tmp)")
            }
            offset += written
          }
        }
        guard fchmod(dstFD, mode) == 0 else {
          throw POSIXErrorCodeWrapper(code: errno, operation: "fchmod(replace_tmp)")
        }
        while Darwin.fsync(dstFD) < 0 {
          if errno == EINTR { continue }
          throw POSIXErrorCodeWrapper(code: errno, operation: "fsync(replace_tmp)")
        }
        closed = true
        if closeFile(dstFD) < 0 && errno != EINTR {
          throw POSIXErrorCodeWrapper(code: errno, operation: "close(replace_tmp)")
        }
        staged = true
        return tempName
      }

      let tempName: String
      do {
        tempName = try stageTemp()
      } catch let err as POSIXErrorCodeWrapper where err.code == ENOSPC {
        var recheck = stat()
        guard fstatat(parentFD, targetName, &recheck, AT_SYMLINK_NOFOLLOW) == 0,
          (recheck.st_mode & S_IFMT) == S_IFREG
        else {
          throw AppleStubBuilderError.unsafeFilesystemPath(
            "target image changed type before ENOSPC unlink: \(targetName)"
          )
        }
        guard unlinkat(parentFD, targetName, 0) == 0 else {
          throw AppleStubBuilderError.ioFailed(
            operation: "unlinkat(enospc_fallback)",
            detail: "errno \(errno)"
          )
        }
        do {
          tempName = try stageTemp()
        } catch let retryErr as POSIXErrorCodeWrapper {
          throw AppleStubBuilderError.ioFailed(
            operation: retryErr.operation,
            detail: "errno \(retryErr.code)"
          )
        }
      } catch let err as POSIXErrorCodeWrapper {
        throw AppleStubBuilderError.ioFailed(operation: err.operation, detail: "errno \(err.code)")
      }

      guard renameat(parentFD, tempName, parentFD, targetName) == 0 else {
        let err = errno
        _ = unlinkat(parentFD, tempName, 0)
        throw AppleStubBuilderError.ioFailed(operation: "renameat(replace)", detail: "errno \(err)")
      }
      try fsyncFD(parentFD, operation: "fsync(replace_parent)")
    }

    static func readRelativeRegularFile(
      under root: URL,
      components: [String],
      maximumBytes: Int,
      requireTrustedAsset: Bool = false,
      requireOwnerExecutable: Bool = false
    ) throws -> Data {
      guard let fileName = components.last else {
        throw AppleStubBuilderError.unsafeFilesystemPath("empty relative path")
      }
      var dirFD = try openDirectoryFD(at: root, requirePrivate0700: false)
      defer { closeFD(dirFD) }
      if requireTrustedAsset {
        try validateAssetStat(fd: dirFD, label: root.lastPathComponent)
      }

      for component in components.dropLast() {
        let nextFD = openat(
          dirFD,
          component,
          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
        )
        guard nextFD >= 0 else {
          throw AppleStubBuilderError.unsafeFilesystemPath(
            "cannot open subdirectory \(component) safely"
          )
        }
        if requireTrustedAsset {
          do {
            try validateAssetStat(fd: nextFD, label: component)
          } catch {
            closeFD(nextFD)
            throw error
          }
        }
        closeFD(dirFD)
        dirFD = nextFD
      }

      let fileFD = try openRegularReadOnlyAt(parentFD: dirFD, name: fileName)
      defer { closeFD(fileFD) }
      if requireTrustedAsset {
        try validateAssetStat(fd: fileFD, label: components.joined(separator: "/"))
      }
      if requireOwnerExecutable {
        var st = stat()
        guard fstat(fileFD, &st) == 0,
          (st.st_mode & S_IFMT) == S_IFREG,
          (st.st_mode & S_IXUSR) != 0
        else {
          throw AppleStubBuilderError.unsafeFilesystemPath(
            "\(fileName) must be an owner-executable regular file"
          )
        }
      }
      return try readBoundedFD(fileFD, maximumBytes: maximumBytes)
    }

    static func readBoundedRegularFile(at url: URL, maximumBytes: Int) throws -> Data {
      let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
      guard fd >= 0 else {
        throw AppleStubBuilderError.unsafeFilesystemPath(
          "cannot open \(url.path) safely (errno \(errno))"
        )
      }
      defer { closeFD(fd) }
      var st = stat()
      guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else {
        throw AppleStubBuilderError.unsafeFilesystemPath("not a regular file: \(url.path)")
      }
      return try readBoundedFD(fd, maximumBytes: maximumBytes)
    }

    static func sha256File(at url: URL) throws -> SHA256Digest {
      let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
      guard fd >= 0 else {
        throw AppleStubBuilderError.ioFailed(operation: "open(sha256)", detail: "errno \(errno)")
      }
      defer { closeFD(fd) }
      var st = stat()
      guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else {
        throw AppleStubBuilderError.unsafeFilesystemPath("not a regular file: \(url.path)")
      }
      var hasher = CryptoKit.SHA256()
      var buf = [UInt8](repeating: 0, count: 1_048_576)
      while true {
        let count: Int = buf.withUnsafeMutableBytes { raw in
          while true {
            let n = Darwin.read(fd, raw.baseAddress, raw.count)
            if n < 0, errno == EINTR { continue }
            return n
          }
        }
        if count < 0 {
          throw AppleStubBuilderError.ioFailed(operation: "read(sha256)", detail: "errno \(errno)")
        }
        if count == 0 { break }
        hasher.update(data: Data(buf[0..<count]))
      }
      return SHA256Digest(rawValue: SHA256Digest.prefixedHex(hasher.finalize()))!
    }

    static func entryExistsAt(dirFD: Int32, name: String) -> Bool {
      var st = stat()
      return fstatat(dirFD, name, &st, AT_SYMLINK_NOFOLLOW) == 0
    }

    static func renameRegularAt(dirFD: Int32, from: String, to: String) throws {
      var srcStat = stat()
      guard fstatat(dirFD, from, &srcStat, AT_SYMLINK_NOFOLLOW) == 0,
        (srcStat.st_mode & S_IFMT) == S_IFREG
      else {
        throw AppleStubBuilderError.unsafeFilesystemPath("source \(from) is not a regular file")
      }
      var dstStat = stat()
      if fstatat(dirFD, to, &dstStat, AT_SYMLINK_NOFOLLOW) == 0,
        (dstStat.st_mode & S_IFMT) != S_IFREG
      {
        throw AppleStubBuilderError.unsafeFilesystemPath("destination \(to) is not a regular file")
      }
      guard renameat(dirFD, from, dirFD, to) == 0 else {
        throw AppleStubBuilderError.ioFailed(operation: "renameat", detail: "errno \(errno)")
      }
      try fsyncFD(dirFD, operation: "fsync(visibility_transition)")
    }

    static func unlinkIfRegular(at url: URL) throws {
      let parentFD = try openDirectoryFD(
        at: url.deletingLastPathComponent(),
        requirePrivate0700: false
      )
      defer { closeFD(parentFD) }
      var st = stat()
      let name = url.lastPathComponent
      if fstatat(parentFD, name, &st, AT_SYMLINK_NOFOLLOW) == 0,
        (st.st_mode & S_IFMT) == S_IFREG
      {
        _ = unlinkat(parentFD, name, 0)
      }
    }

    enum DirectoryReadStep {
      case entry(String)
      case eof
      case error(Int32)
    }

    static func listDirectoryNames(atFD fd: Int32) throws -> [String] {
      let dupFD = dup(fd)
      guard dupFD >= 0 else {
        throw AppleStubBuilderError.ioFailed(operation: "dup(dir)", detail: "errno \(errno)")
      }
      guard let dir = fdopendir(dupFD) else {
        closeFD(dupFD)
        throw AppleStubBuilderError.ioFailed(operation: "fdopendir", detail: "errno \(errno)")
      }
      defer { closedir(dir) }
      rewinddir(dir)

      return try listDirectoryNames {
        errno = 0
        guard let entry = readdir(dir) else {
          let err = errno
          return err == 0 ? .eof : .error(err)
        }
        let name = withUnsafePointer(to: &entry.pointee.d_name) { ptr in
          ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXPATHLEN)) { cstr in
            String(cString: cstr)
          }
        }
        return .entry(name)
      }
    }

    static func listDirectoryNames(using next: () -> DirectoryReadStep) throws -> [String] {
      var names = [String]()
      while true {
        switch next() {
        case .entry(let name):
          if name != "." && name != ".." {
            names.append(name)
          }
        case .eof:
          return names
        case .error(let err):
          throw AppleStubBuilderError.ioFailed(operation: "readdir", detail: "errno \(err)")
        }
      }
    }

    private static func readBoundedFD(_ fd: Int32, maximumBytes: Int) throws -> Data {
      var st = stat()
      guard fstat(fd, &st) == 0, st.st_size >= 0, st.st_size <= Int64(maximumBytes) else {
        throw AppleStubBuilderError.unsafeFilesystemPath("file exceeds maximum allowed size")
      }
      var data = Data()
      data.reserveCapacity(Int(st.st_size))
      var buf = [UInt8](repeating: 0, count: 65_536)
      while true {
        let count: Int = buf.withUnsafeMutableBytes { raw in
          while true {
            let n = Darwin.read(fd, raw.baseAddress, raw.count)
            if n < 0, errno == EINTR { continue }
            return n
          }
        }
        if count < 0 {
          throw AppleStubBuilderError.ioFailed(operation: "read", detail: "errno \(errno)")
        }
        if count == 0 { break }
        guard data.count + count <= maximumBytes else {
          throw AppleStubBuilderError.unsafeFilesystemPath("file grew beyond maximum allowed size")
        }
        data.append(contentsOf: buf[0..<count])
      }
      return data
    }

    private struct POSIXErrorCodeWrapper: Error {
      let code: Int32
      let operation: String
    }
  }
#endif
