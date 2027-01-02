#if os(macOS)
  import Compression
  import CryptoKit
  import Darwin
  import Foundation
  import zlib

  public enum PayloadZIPArchiveError: Error, Equatable, Sendable {
    case artifactIdentityMismatch(String)
    case invalidMetadata(String)
    case invalidArchive(String)
    case unsafeMemberPath(String)
    case missingRequiredMember(String)
    case emptyRequiredMember(String)
    case invalidImageSize(member: String, detail: String)
    case memberTooLarge(member: String, sizeBytes: UInt64, limitBytes: Int)
    case ioFailed(operation: String, errno: Int32)
    case contentMismatch(String)
    case missingTarMember(String)
  }

  /// Complete full-OS partition specification decoded from `installer_data.json`
  /// / staged catalog `metadata.json`.
  public struct NativeMetadataPartitionSpec: Equatable, Sendable {
    public let name: String
    public let type: String
    public let sizeBytes: UInt64
    public let format: String?
    public let volumeID: String?
    public let source: String?
    public let image: String?
    public let expand: Bool
    public let copyFirmware: Bool
    public let copyInstallerData: Bool

    public init(
      name: String,
      type: String,
      sizeBytes: UInt64,
      format: String? = nil,
      volumeID: String? = nil,
      source: String? = nil,
      image: String? = nil,
      expand: Bool = false,
      copyFirmware: Bool = false,
      copyInstallerData: Bool = false
    ) {
      self.name = name
      self.type = type
      self.sizeBytes = sizeBytes
      self.format = format
      self.volumeID = volumeID
      self.source = source
      self.image = image
      self.expand = expand
      self.copyFirmware = copyFirmware
      self.copyInstallerData = copyInstallerData
    }
  }

  /// Complete executor-level metadata model parsed from the verified `metadata`
  /// descriptor, covering every field required by `omarchy_asahi.py:2890-2978`,
  /// `Stage1BootObjectBuilder`, `NativeTargetPartitioner`, and
  /// `PrivilegedFirmwareAcquisition`.
  public struct NativeFullOSPackageMetadata: Equatable, Sendable {
    public static let expectedBootObject = "m1n1.bin"
    public static let expectedNextObject = "m1n1/boot.bin"
    public static let expectedIcon = "omarchy-volume.icns"
    public static let nativeRecoveryGUIMode = "omarchy-native-v1"
    public static let maximumMetadataBytes = 1_048_576

    public let packageName: String
    public let defaultOSName: String
    public let bootObject: String
    public let nextObject: String
    public let icon: String
    public let supportedFirmware: [String]
    public let allowedDeviceClasses: [String]?
    public let excludedDeviceClasses: [String]?
    public let efiPartition: NativeMetadataPartitionSpec
    public let bootPartition: NativeMetadataPartitionSpec
    public let rootPartition: NativeMetadataPartitionSpec
    public let recoveryGUI: String?
    public let auroraStage1: CommonStage1Policy?
    public let requiredNeoPeripherals: Set<FirmwarePeripheralRequirement>

    public var usesNativeRecoveryPayload: Bool {
      recoveryGUI == Self.nativeRecoveryGUIMode
    }

    public static func parse(from data: Data) throws -> NativeFullOSPackageMetadata {
      guard !data.isEmpty, data.count <= maximumMetadataBytes else {
        throw PayloadZIPArchiveError.invalidMetadata("metadata size out of bounds")
      }
      guard
        let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
        let osList = root["os_list"] as? [[String: Any]]
      else {
        throw PayloadZIPArchiveError.invalidMetadata("metadata missing os_list")
      }
      let targets = osList.filter {
        ($0["omarchy_target"] as? String) == InstallerPayloadMetadata.targetIdentifier
      }
      guard targets.count == 1, let entry = targets.first else {
        throw PayloadZIPArchiveError.invalidMetadata(
          "metadata missing unique apple-silicon-full-os")
      }

      guard let packageName = entry["package"] as? String,
        !packageName.isEmpty,
        !packageName.contains("/"),
        !packageName.contains("\\"),
        !packageName.contains("\0")
      else {
        throw PayloadZIPArchiveError.invalidMetadata("invalid package name")
      }
      let defaultOSName: String
      if let rawName = entry["default_os_name"] as? String,
        !rawName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
      {
        defaultOSName = rawName
      } else {
        defaultOSName = "Omarchy"
      }
      guard let bootObject = entry["boot_object"] as? String,
        bootObject == expectedBootObject,
        let nextObject = entry["next_object"] as? String,
        nextObject == expectedNextObject
      else {
        throw PayloadZIPArchiveError.invalidMetadata("invalid Omarchy boot chain metadata")
      }
      guard let icon = entry["icon"] as? String, icon == expectedIcon else {
        throw PayloadZIPArchiveError.invalidMetadata(
          "invalid Omarchy Startup Options icon metadata")
      }
      guard let supportedFirmware = entry["supported_fw"] as? [String],
        !supportedFirmware.isEmpty
      else {
        throw PayloadZIPArchiveError.invalidMetadata("missing supported_fw")
      }

      let allowedDeviceClasses: [String]?
      if let rawAllowed = entry["allowed_device_classes"] {
        guard let values = rawAllowed as? [String] else {
          throw PayloadZIPArchiveError.invalidMetadata("invalid allowed_device_classes")
        }
        allowedDeviceClasses = values.map { $0.lowercased() }
      } else {
        allowedDeviceClasses = nil
      }

      let excludedDeviceClasses: [String]?
      if let rawExcluded = entry["excluded_device_classes"] {
        guard let values = rawExcluded as? [String] else {
          throw PayloadZIPArchiveError.invalidMetadata("invalid excluded_device_classes")
        }
        excludedDeviceClasses = values.map { $0.lowercased() }
      } else {
        excludedDeviceClasses = nil
      }

      let recoveryGUI: String?
      if let rawGUI = entry["recovery_gui"] {
        guard let mode = rawGUI as? String, mode == nativeRecoveryGUIMode else {
          throw PayloadZIPArchiveError.invalidMetadata("unsupported recovery_gui mode")
        }
        recoveryGUI = mode
      } else {
        recoveryGUI = nil
      }

      let auroraStage1: CommonStage1Policy?
      do {
        auroraStage1 = try CommonStage1Policy.parse(from: entry["aurora_stage1"])
      } catch {
        throw PayloadZIPArchiveError.invalidMetadata("invalid aurora_stage1 contract: \(error)")
      }

      var requiredNeoPeripherals = Set<FirmwarePeripheralRequirement>()
      if let rawRequired = entry["required_neo_peripherals"] {
        guard let values = rawRequired as? [String] else {
          throw PayloadZIPArchiveError.invalidMetadata("invalid required_neo_peripherals")
        }
        for value in values {
          switch value {
          case "radio":
            requiredNeoPeripherals.insert(.radio)
          case "touch-id":
            requiredNeoPeripherals.insert(.touchID)
          default:
            throw PayloadZIPArchiveError.invalidMetadata(
              "unsupported required_neo_peripherals entry: \(value)")
          }
        }
      }

      guard let rawPartitions = entry["partitions"] as? [[String: Any]],
        rawPartitions.count == 3
      else {
        throw PayloadZIPArchiveError.invalidMetadata("invalid Omarchy full-OS partitions")
      }

      let specs = try rawPartitions.map(parsePartition)
      let efi = specs[0]
      let boot = specs[1]
      let rootPart = specs[2]

      guard efi.name == "EFI",
        efi.type == "EFI",
        efi.source == "esp",
        efi.image == nil,
        !efi.expand,
        efi.format == "fat",
        efi.copyFirmware,
        efi.copyInstallerData
      else {
        throw PayloadZIPArchiveError.invalidMetadata("invalid EFI partition contract")
      }
      if let volumeID = efi.volumeID {
        guard TargetPartitionCommandBuilder.isValidFAT32VolumeID(volumeID) else {
          throw PayloadZIPArchiveError.invalidMetadata("invalid EFI FAT volume_id")
        }
      }
      guard boot.name == "Boot",
        boot.type == "Linux",
        boot.source == nil,
        boot.image == "boot.img",
        !boot.expand
      else {
        throw PayloadZIPArchiveError.invalidMetadata("invalid Boot partition contract")
      }
      guard rootPart.name == "Root",
        rootPart.type == "Linux",
        rootPart.source == nil,
        rootPart.image == "root.img",
        rootPart.expand
      else {
        throw PayloadZIPArchiveError.invalidMetadata("invalid Root partition contract")
      }

      return NativeFullOSPackageMetadata(
        packageName: packageName,
        defaultOSName: defaultOSName,
        bootObject: bootObject,
        nextObject: nextObject,
        icon: icon,
        supportedFirmware: supportedFirmware,
        allowedDeviceClasses: allowedDeviceClasses,
        excludedDeviceClasses: excludedDeviceClasses,
        efiPartition: efi,
        bootPartition: boot,
        rootPartition: rootPart,
        recoveryGUI: recoveryGUI,
        auroraStage1: auroraStage1,
        requiredNeoPeripherals: requiredNeoPeripherals
      )
    }

    public func toPlannerMetadata() -> InstallerPayloadMetadata {
      InstallerPayloadMetadata(
        defaultOSName: defaultOSName,
        supportedFirmware: supportedFirmware,
        partitions: [
          InstallerPayloadMetadata.PartitionSpec(
            name: efiPartition.name,
            type: efiPartition.type,
            sizeBytes: efiPartition.sizeBytes,
            expand: efiPartition.expand
          ),
          InstallerPayloadMetadata.PartitionSpec(
            name: bootPartition.name,
            type: bootPartition.type,
            sizeBytes: bootPartition.sizeBytes,
            expand: bootPartition.expand
          ),
          InstallerPayloadMetadata.PartitionSpec(
            name: rootPartition.name,
            type: rootPartition.type,
            sizeBytes: rootPartition.sizeBytes,
            expand: rootPartition.expand
          ),
        ],
        allowedDeviceClasses: allowedDeviceClasses,
        excludedDeviceClasses: excludedDeviceClasses ?? []
      )
    }

    public func toOSPartitionSpecs() -> [OSPartitionSpec] {
      [
        OSPartitionSpec(
          role: .efi,
          name: efiPartition.name,
          partitionType: efiPartition.type,
          expectedContentTypes: ["EFI", "EFI System Partition"],
          sizeBytes: efiPartition.sizeBytes,
          expand: false,
          format: .fat32(volumeID: efiPartition.volumeID)
        ),
        OSPartitionSpec(
          role: .boot,
          name: bootPartition.name,
          partitionType: bootPartition.type,
          expectedContentTypes: ["Linux Filesystem"],
          sizeBytes: bootPartition.sizeBytes,
          expand: false,
          format: .none
        ),
        OSPartitionSpec(
          role: .root,
          name: rootPartition.name,
          partitionType: rootPartition.type,
          expectedContentTypes: ["Linux Filesystem"],
          sizeBytes: rootPartition.sizeBytes,
          expand: true,
          format: .none
        ),
      ]
    }

    private static func parsePartition(_ raw: [String: Any]) throws -> NativeMetadataPartitionSpec {
      guard let name = raw["name"] as? String, !name.isEmpty,
        let type = raw["type"] as? String, !type.isEmpty,
        let sizeString = raw["size"] as? String,
        let sizeBytes = InstallerPayloadMetadata.parseSize(sizeString),
        sizeBytes > 0
      else {
        throw PayloadZIPArchiveError.invalidMetadata("invalid partition size or identity")
      }
      let volumeID: String?
      if let rawVol = raw["volume_id"] {
        guard let str = rawVol as? String, !str.isEmpty else {
          throw PayloadZIPArchiveError.invalidMetadata("invalid volume_id value")
        }
        volumeID = str
      } else {
        volumeID = nil
      }
      let format = raw["format"] as? String
      let source = raw["source"] as? String
      let image = raw["image"] as? String
      let expand = (raw["expand"] as? Bool) ?? false
      let copyFirmware = (raw["copy_firmware"] as? Bool) ?? false
      let copyInstallerData = (raw["copy_installer_data"] as? Bool) ?? false
      return NativeMetadataPartitionSpec(
        name: name,
        type: type,
        sizeBytes: sizeBytes,
        format: format,
        volumeID: volumeID,
        source: source,
        image: image,
        expand: expand,
        copyFirmware: copyFirmware,
        copyInstallerData: copyInstallerData
      )
    }
  }

  /// Scratch copy of the payload-embedded `omarchy-native-v1` Recovery template
  /// extracted from `esp/aurora/recovery/`.
  public struct ExtractedPayloadRecoveryTemplate: Sendable {
    public let directory: URL
    public let appURL: URL
    public let manifestURL: URL

    public func remove() {
      try? FileManager.default.removeItem(at: directory)
    }
  }

  /// ZIP64 archive reader bound to an already-verified `O_RDONLY` `payload.zip`
  /// descriptor, eliminating pathname-reopen TOCTOU and redundant 3.5 GiB
  /// temporary extractions.
  public final class PayloadZIPArchive: @unchecked Sendable {
    public static let recoveryAppPrefix =
      "esp/aurora/recovery/\(InstallerProductIdentity.recoveryAppBundleName)/"
    public static let recoveryManifestMember = "esp/aurora/recovery/omarchy-recovery-app.json"
    public static let auroraUKIMember = "esp/EFI/Linux/omarchy_linux-aurora.efi"
    private static let readbackChunkBytes = 4 * 1_024 * 1_024
    private static let maximumPEHeaderBytes = 8 * 1_024
    private static let maximumUKIUnameBytes = 256

    public let fileName: String
    public let totalSizeBytes: UInt64
    public let containerSHA256: SHA256Digest
    /// Shared sorted list of non-directory `esp/` members used consistently
    /// across strategy resolution, `ESPBoardLayout.plan`/`apply`, and ESP
    /// tree verification.
    public let nonDirectoryESPMembers: [String]

    private let fileHandle: FileHandle
    private let expectedDeviceID: dev_t?
    private let expectedInode: ino_t?
    private let recordsByPath: [String: ZIPCentralDirectoryRecord]
    private let allRecords: [ZIPCentralDirectoryRecord]

    public convenience init(verifiedHandle: VerifiedImportedArtifactHandle) throws {
      guard let digest = SHA256Digest(rawValue: verifiedHandle.digest) else {
        throw PayloadZIPArchiveError.artifactIdentityMismatch(
          "payload handle digest is not a valid sha256 digest")
      }
      try self.init(
        fileHandle: verifiedHandle.fileHandle,
        fileName: verifiedHandle.fileName,
        totalSizeBytes: verifiedHandle.sizeBytes,
        containerSHA256: digest,
        expectedDeviceID: verifiedHandle.deviceID,
        expectedInode: verifiedHandle.inode
      )
    }

    public init(
      fileHandle: FileHandle,
      fileName: String,
      totalSizeBytes: UInt64,
      containerSHA256: SHA256Digest,
      expectedDeviceID: dev_t? = nil,
      expectedInode: ino_t? = nil
    ) throws {
      self.fileHandle = fileHandle
      self.fileName = fileName
      self.totalSizeBytes = totalSizeBytes
      self.containerSHA256 = containerSHA256
      self.expectedDeviceID = expectedDeviceID
      self.expectedInode = expectedInode

      try Self.verifyDescriptor(
        fd: fileHandle.fileDescriptor,
        expectedSize: totalSizeBytes,
        expectedDeviceID: expectedDeviceID,
        expectedInode: expectedInode
      )

      let parsedRecords: [ZIPCentralDirectoryRecord]
      do {
        parsedRecords = try ZIPCentralDirectoryParser.parse(totalSize: totalSizeBytes) {
          offset, length in
          try Self.preadExact(fd: fileHandle.fileDescriptor, offset: offset, length: length)
        }
      } catch {
        throw PayloadZIPArchiveError.invalidArchive(
          "failed to parse ZIP central directory: \(error)")
      }

      var map = [String: ZIPCentralDirectoryRecord]()
      map.reserveCapacity(parsedRecords.count)
      var espFiles = [String]()
      for record in parsedRecords {
        let path = record.info.path
        try Self.validateMemberPath(path, isDirectory: record.info.isDirectory)
        guard !record.info.isSymbolicLink else {
          throw PayloadZIPArchiveError.unsafeMemberPath("symbolic link in payload ZIP: \(path)")
        }
        guard map[path] == nil else {
          throw PayloadZIPArchiveError.invalidArchive("duplicate ZIP member: \(path)")
        }
        map[path] = record
        if !record.info.isDirectory && path.hasPrefix("esp/") {
          espFiles.append(path)
        }
      }
      self.recordsByPath = map
      self.allRecords = parsedRecords
      self.nonDirectoryESPMembers = espFiles.sorted()
    }

    public func memberInfo(at path: String) -> StubIPSWEntryInfo? {
      recordsByPath[path]?.info
    }

    public var allMemberPaths: [String] {
      allRecords.map(\.info.path)
    }

    /// Validates the full-OS payload ZIP contract matching
    /// `omarchy_asahi.py:2890-2978` before any disk mutation.
    public func validateFullOSPackage(
      metadata: NativeFullOSPackageMetadata,
      strategy: Stage1BootStrategy? = nil
    ) throws {
      guard metadata.packageName == fileName else {
        throw PayloadZIPArchiveError.invalidMetadata("metadata package does not match payload")
      }
      var required = [
        "boot.img",
        "root.img",
        "esp/m1n1/boot.bin",
        "esp/EFI/BOOT/BOOTAA64.EFI",
        metadata.icon,
      ]
      if metadata.usesNativeRecoveryPayload {
        required.append(Self.recoveryManifestMember)
        let hasRecoveryApp = allRecords.contains {
          !$0.info.isDirectory && $0.info.path.hasPrefix(Self.recoveryAppPrefix)
        }
        guard hasRecoveryApp else {
          throw PayloadZIPArchiveError.missingRequiredMember(Self.recoveryAppPrefix)
        }
      }
      if let strategy {
        switch strategy {
        case .confinedMachO(let selection):
          required.append(selection.stage1Member)
          required.append(selection.stage2Member)
          guard let stage2Record = recordsByPath[selection.stage2Member],
            !stage2Record.info.isDirectory
          else {
            throw PayloadZIPArchiveError.missingRequiredMember(selection.stage2Member)
          }
          guard stage2Record.info.uncompressedSize > 0,
            stage2Record.info.uncompressedSize
              <= UInt64(Stage1BootObjectBuilder.maxConfinedStage2Bytes)
          else {
            throw PayloadZIPArchiveError.invalidImageSize(
              member: selection.stage2Member,
              detail: "confined Stage 2 size must be between 1 byte and 16 MiB"
            )
          }
        case .standardMachO(let selection):
          required.append(selection.stage1Member)
          required.append(selection.stage2Member)
          guard let stage2Record = recordsByPath[selection.stage2Member],
            !stage2Record.info.isDirectory
          else {
            throw PayloadZIPArchiveError.missingRequiredMember(selection.stage2Member)
          }
          guard stage2Record.info.uncompressedSize > 0,
            stage2Record.info.uncompressedSize
              <= UInt64(Stage1BootObjectBuilder.maxStandardStage2Bytes)
          else {
            throw PayloadZIPArchiveError.invalidImageSize(
              member: selection.stage2Member,
              detail: "standard Stage 2 size must be between 1 byte and 256 MiB"
            )
          }
        case .commonAuroraRaw(let spec), .boardAuroraRaw(let spec):
          required.append(spec.member)
        case .legacyM1N1:
          break
        }
      }
      if let standardStage2 = recordsByPath[Stage1BootObjectBuilder.standardStage2Member],
        !standardStage2.info.isDirectory,
        standardStage2.info.uncompressedSize == 0
          || standardStage2.info.uncompressedSize
            > UInt64(Stage1BootObjectBuilder.maxStandardStage2Bytes)
      {
        throw PayloadZIPArchiveError.invalidImageSize(
          member: Stage1BootObjectBuilder.standardStage2Member,
          detail: "standard Stage 2 size must be between 1 byte and 256 MiB"
        )
      }

      for member in required {
        guard let record = recordsByPath[member], !record.info.isDirectory else {
          throw PayloadZIPArchiveError.missingRequiredMember(member)
        }
        guard record.info.uncompressedSize > 0 else {
          throw PayloadZIPArchiveError.emptyRequiredMember(member)
        }
      }

      let imageChecks: [(String, UInt64)] = [
        ("boot.img", metadata.bootPartition.sizeBytes),
        ("root.img", metadata.rootPartition.sizeBytes),
      ]
      for (imageName, partitionCapacity) in imageChecks {
        guard let record = recordsByPath[imageName], !record.info.isDirectory else {
          throw PayloadZIPArchiveError.missingRequiredMember(imageName)
        }
        let imageSize = record.info.uncompressedSize
        guard imageSize > 0 else {
          throw PayloadZIPArchiveError.emptyRequiredMember(imageName)
        }
        guard imageSize % 4_096 == 0 else {
          throw PayloadZIPArchiveError.invalidImageSize(
            member: imageName,
            detail: "image size \(imageSize) is not 4 KiB aligned"
          )
        }
        guard imageSize <= partitionCapacity else {
          throw PayloadZIPArchiveError.invalidImageSize(
            member: imageName,
            detail: "image size \(imageSize) exceeds partition capacity \(partitionCapacity)"
          )
        }
      }
    }

    public func readMemberData(at path: String, maximumBytes: Int = 64 * 1_024 * 1_024) throws
      -> Data
    {
      try verifyCurrentDescriptor()
      guard let record = recordsByPath[path], !record.info.isDirectory else {
        throw PayloadZIPArchiveError.missingRequiredMember(path)
      }
      guard record.info.uncompressedSize <= UInt64(maximumBytes) else {
        throw PayloadZIPArchiveError.memberTooLarge(
          member: path,
          sizeBytes: record.info.uncompressedSize,
          limitBytes: maximumBytes
        )
      }
      var result = Data()
      result.reserveCapacity(Int(record.info.uncompressedSize))
      try streamRecord(record) { chunk in
        result.append(chunk)
      }
      return result
    }

    /// Streams an ARM64 PE32+ UKI member and extracts its `.uname` section
    /// without buffering the entire UKI in memory. Returns `nil` when the member
    /// is missing or its layout is unknown; read, decompression and CRC errors throw.
    public func readUKIUname(at path: String = PayloadZIPArchive.auroraUKIMember) throws -> String?
    {
      try verifyCurrentDescriptor()
      guard let record = recordsByPath[path], !record.info.isDirectory else {
        return nil
      }
      var hasUnknownLayout = false
      var headerBuffer = Data()
      var parsedSection: (offset: UInt64, length: Int)?
      var unameBytes = Data()
      var streamOffset: UInt64 = 0

      try streamRecord(record) { chunk in
        let chunkStart = streamOffset
        let chunkEnd = chunkStart + UInt64(chunk.count)
        defer { streamOffset = chunkEnd }
        // Keep reading to the end, so the CRC is still checked.
        if hasUnknownLayout { return }

        if parsedSection == nil, headerBuffer.count < Self.maximumPEHeaderBytes {
          let take = min(chunk.count, Self.maximumPEHeaderBytes - headerBuffer.count)
          headerBuffer.append(chunk.prefix(take))
          let location: (offset: UInt64, length: Int)?
          do {
            location = try Self.parsePEUnameSectionLocation(
              from: headerBuffer,
              totalSize: record.info.uncompressedSize
            )
          } catch {
            hasUnknownLayout = true
            return
          }
          if let section = location {
            parsedSection = section
            if section.offset < UInt64(headerBuffer.count) {
              let start = Int(section.offset)
              let available = min(section.length, headerBuffer.count - start)
              unameBytes.append(headerBuffer[start..<(start + available)])
            }
            let alreadyCapturedEnd = max(UInt64(headerBuffer.count), section.offset)
            let targetEnd = section.offset + UInt64(section.length)
            if chunkEnd > alreadyCapturedEnd, targetEnd > alreadyCapturedEnd {
              let copyStart = max(chunkStart, alreadyCapturedEnd)
              let copyEnd = min(chunkEnd, targetEnd)
              if copyEnd > copyStart {
                let localStart = chunk.startIndex + Int(copyStart - chunkStart)
                let localEnd = chunk.startIndex + Int(copyEnd - chunkStart)
                unameBytes.append(chunk[localStart..<localEnd])
              }
            }
            return
          }
        }

        if let section = parsedSection, unameBytes.count < section.length {
          let targetStart = section.offset + UInt64(unameBytes.count)
          let targetEnd = section.offset + UInt64(section.length)
          let copyStart = max(chunkStart, targetStart)
          let copyEnd = min(chunkEnd, targetEnd)
          if copyEnd > copyStart {
            let localStart = chunk.startIndex + Int(copyStart - chunkStart)
            let localEnd = chunk.startIndex + Int(copyEnd - chunkStart)
            unameBytes.append(chunk[localStart..<localEnd])
          }
        }
      }

      guard let section = parsedSection, unameBytes.count == section.length else {
        return nil
      }
      let trimmedBytes = unameBytes.prefix { $0 != 0 }
      guard let raw = String(data: Data(trimmedBytes), encoding: .utf8) else { return nil }
      let release = raw.trimmingCharacters(in: .whitespacesAndNewlines)
      return release.isEmpty ? nil : release
    }

    static func parsePEUnameSectionLocation(
      from header: Data,
      totalSize: UInt64
    ) throws -> (offset: UInt64, length: Int)? {
      guard header.count >= 64 else { return nil }
      let base = header.startIndex
      guard header[base] == 0x4D, header[base + 1] == 0x5A else {
        throw PayloadZIPArchiveError.invalidArchive("UKI is not a PE image")
      }
      let peOffset = Int(readUInt32LE(header, at: 60))
      guard peOffset >= 64, peOffset + 24 <= Self.maximumPEHeaderBytes else {
        throw PayloadZIPArchiveError.invalidArchive("UKI PE header offset out of bounds")
      }
      guard header.count >= peOffset + 24 else { return nil }
      guard header[base + peOffset] == 0x50, header[base + peOffset + 1] == 0x45,
        header[base + peOffset + 2] == 0, header[base + peOffset + 3] == 0
      else {
        throw PayloadZIPArchiveError.invalidArchive("UKI is missing PE signature")
      }
      let machine = readUInt16LE(header, at: peOffset + 4)
      let sectionCount = Int(readUInt16LE(header, at: peOffset + 6))
      let optionalSize = Int(readUInt16LE(header, at: peOffset + 20))
      let tableOffset = peOffset + 24 + optionalSize
      let tableEnd = tableOffset + sectionCount * 40
      guard machine == 0xAA64,
        (1...96).contains(sectionCount),
        optionalSize >= 112,
        tableEnd <= Self.maximumPEHeaderBytes
      else {
        throw PayloadZIPArchiveError.invalidArchive("UKI is not a bounded ARM64 PE32+ image")
      }
      guard header.count >= tableEnd else { return nil }
      let optionalMagic = readUInt16LE(header, at: peOffset + 24)
      guard optionalMagic == 0x020B else {
        throw PayloadZIPArchiveError.invalidArchive("UKI is not a PE32+ image")
      }

      for index in 0..<sectionCount {
        let entry = tableOffset + index * 40
        let nameBytes = header[(base + entry)..<(base + entry + 8)].prefix { $0 != 0 }
        guard let name = String(data: Data(nameBytes), encoding: .ascii), name == ".uname" else {
          continue
        }
        let virtualSize = UInt64(readUInt32LE(header, at: entry + 8))
        let rawSize = UInt64(readUInt32LE(header, at: entry + 16))
        let rawOffset = UInt64(readUInt32LE(header, at: entry + 20))
        guard rawOffset >= UInt64(tableEnd),
          rawSize > 0,
          virtualSize > 0,
          rawOffset + rawSize <= totalSize
        else {
          throw PayloadZIPArchiveError.invalidArchive("UKI .uname section bounds are invalid")
        }
        let length = Int(min(UInt64(Self.maximumUKIUnameBytes), min(virtualSize, rawSize)))
        return (offset: rawOffset, length: length)
      }
      throw PayloadZIPArchiveError.invalidArchive("UKI is missing .uname section")
    }

    private static func readUInt16LE(_ data: Data, at offset: Int) -> UInt16 {
      let base = data.startIndex + offset
      return UInt16(data[base]) | (UInt16(data[base + 1]) << 8)
    }

    private static func readUInt32LE(_ data: Data, at offset: Int) -> UInt32 {
      let base = data.startIndex + offset
      return UInt32(data[base])
        | (UInt32(data[base + 1]) << 8)
        | (UInt32(data[base + 2]) << 16)
        | (UInt32(data[base + 3]) << 24)
    }

    /// Streams a ZIP member directly to `destinationURL` atomically with
    /// explicit POSIX file mode `mode` and `fsync` (independent of process umask).
    public func extractMember(
      at path: String,
      to destinationURL: URL,
      fileMode: mode_t = 0o644,
      directoryMode: mode_t = 0o755
    ) throws {
      try verifyCurrentDescriptor()
      guard let record = recordsByPath[path], !record.info.isDirectory else {
        throw PayloadZIPArchiveError.missingRequiredMember(path)
      }
      let parentURL = destinationURL.deletingLastPathComponent()
      try Self.ensureDirectoryHierarchy(at: parentURL, mode: directoryMode)

      let tmpName = ".\(destinationURL.lastPathComponent).tmp.\(UUID().uuidString.lowercased())"
      let tmpURL = parentURL.appendingPathComponent(tmpName, isDirectory: false)
      let fd = Darwin.open(
        tmpURL.path,
        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
        fileMode
      )
      guard fd >= 0 else {
        throw PayloadZIPArchiveError.ioFailed(operation: "open(\(tmpURL.path))", errno: errno)
      }
      var committed = false
      defer {
        Darwin.close(fd)
        if !committed {
          _ = Darwin.unlink(tmpURL.path)
        }
      }
      if fchmod(fd, fileMode) != 0 && errno != ENOTSUP && errno != EPERM {
        throw PayloadZIPArchiveError.ioFailed(operation: "fchmod(\(tmpURL.path))", errno: errno)
      }
      try streamRecord(record) { chunk in
        try Self.writeAll(fd: fd, data: chunk)
      }
      if fsync(fd) != 0 && errno != ENOTSUP && errno != EINVAL {
        throw PayloadZIPArchiveError.ioFailed(operation: "fsync(\(tmpURL.path))", errno: errno)
      }
      guard Darwin.rename(tmpURL.path, destinationURL.path) == 0 else {
        throw PayloadZIPArchiveError.ioFailed(
          operation: "rename(\(destinationURL.path))", errno: errno)
      }
      committed = true
    }

    /// Extracts all non-directory `esp/` members into `espMountURL` creating
    /// parent directories with `directoryMode` and regular files with `fileMode`.
    public func extractESPTree(
      to espMountURL: URL,
      fileMode: mode_t = 0o644,
      directoryMode: mode_t = 0o755
    ) throws {
      for member in nonDirectoryESPMembers {
        let relative = String(member.dropFirst("esp/".count))
        let destination = relative.split(separator: "/").reduce(espMountURL) {
          $0.appendingPathComponent(String($1), isDirectory: false)
        }
        try extractMember(
          at: member,
          to: destination,
          fileMode: fileMode,
          directoryMode: directoryMode
        )
      }
    }

    /// Extracts `esp/aurora/recovery/<recoveryAppBundleName>` and
    /// `esp/aurora/recovery/omarchy-recovery-app.json` into a fresh private
    /// `0700` scratch directory under `scratchParent` with exact template modes
    /// matching `NativeRecoveryTemplate.swift:137-145` (`0700` dirs, `0700`
    /// executable `Contents/MacOS/OmarchyRecovery`, `0400` regular bundle files,
    /// `0600` manifest).
    public func extractPayloadRecoveryTemplate(
      into scratchParent: URL
    ) throws -> ExtractedPayloadRecoveryTemplate {
      try verifyCurrentDescriptor()
      guard recordsByPath[Self.recoveryManifestMember] != nil else {
        throw PayloadZIPArchiveError.missingRequiredMember(Self.recoveryManifestMember)
      }
      let appMembers = nonDirectoryESPMembers.filter { $0.hasPrefix(Self.recoveryAppPrefix) }
      guard !appMembers.isEmpty else {
        throw PayloadZIPArchiveError.missingRequiredMember(Self.recoveryAppPrefix)
      }

      let directory = scratchParent.appendingPathComponent(
        "payload-recovery-\(UUID().uuidString.lowercased())",
        isDirectory: true
      )
      guard Darwin.mkdir(directory.path, 0o700) == 0 else {
        throw PayloadZIPArchiveError.ioFailed(operation: "mkdir(\(directory.path))", errno: errno)
      }
      let appURL = directory.appendingPathComponent(
        InstallerProductIdentity.recoveryAppBundleName,
        isDirectory: true
      )
      let manifestURL = directory.appendingPathComponent(
        "omarchy-recovery-app.json",
        isDirectory: false
      )
      let template = ExtractedPayloadRecoveryTemplate(
        directory: directory,
        appURL: appURL,
        manifestURL: manifestURL
      )
      do {
        guard Darwin.mkdir(appURL.path, 0o700) == 0 else {
          throw PayloadZIPArchiveError.ioFailed(operation: "mkdir(\(appURL.path))", errno: errno)
        }
        for member in appMembers {
          let relative = String(member.dropFirst(Self.recoveryAppPrefix.count))
          let components = relative.split(separator: "/", omittingEmptySubsequences: false)
          guard components.first == "Contents",
            components.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." })
          else {
            throw PayloadZIPArchiveError.unsafeMemberPath(member)
          }
          let dest = components.reduce(appURL) {
            $0.appendingPathComponent(String($1), isDirectory: false)
          }
          let mode: mode_t = relative == "Contents/MacOS/OmarchyRecovery" ? 0o700 : 0o400
          try extractMember(at: member, to: dest, fileMode: mode, directoryMode: 0o700)
        }
        try extractMember(
          at: Self.recoveryManifestMember,
          to: manifestURL,
          fileMode: 0o600,
          directoryMode: 0o700
        )
        return template
      } catch {
        template.remove()
        throw error
      }
    }

    /// Streams `memberPath` from the ZIP archive and compares it byte-for-byte
    /// against an `O_RDONLY | O_NOFOLLOW` regular file at `onDiskURL`, returning
    /// its size and raw 32-byte SHA-256 digest (`omarchy_asahi.py:2830-2885`).
    public func verifyMatchingFile(
      memberPath: String,
      onDiskURL: URL
    ) throws -> (sizeBytes: UInt64, sha256Bytes: [UInt8]) {
      try verifyCurrentDescriptor()
      guard let record = recordsByPath[memberPath], !record.info.isDirectory else {
        throw PayloadZIPArchiveError.missingRequiredMember(memberPath)
      }
      var status = stat()
      guard lstat(onDiskURL.path, &status) == 0 else {
        throw PayloadZIPArchiveError.contentMismatch(
          "expected file missing at \(onDiskURL.path)")
      }
      guard (status.st_mode & S_IFMT) == S_IFREG,
        UInt64(status.st_size) == record.info.uncompressedSize
      else {
        throw PayloadZIPArchiveError.contentMismatch(
          "on-disk file type or size mismatch at \(onDiskURL.path)")
      }
      let fd = Darwin.open(onDiskURL.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
      guard fd >= 0 else {
        throw PayloadZIPArchiveError.ioFailed(operation: "open(\(onDiskURL.path))", errno: errno)
      }
      defer { Darwin.close(fd) }

      var hasher = SHA256()
      var totalCompared: UInt64 = 0
      try streamRecord(record) { expectedChunk in
        var observed = [UInt8](repeating: 0, count: expectedChunk.count)
        var offset = 0
        while offset < expectedChunk.count {
          let readCount = observed.withUnsafeMutableBytes { buf -> Int in
            guard let base = buf.baseAddress else { return -1 }
            return Darwin.read(fd, base.advanced(by: offset), expectedChunk.count - offset)
          }
          if readCount < 0 {
            if errno == EINTR { continue }
            throw PayloadZIPArchiveError.ioFailed(
              operation: "read(\(onDiskURL.path))", errno: errno)
          }
          if readCount == 0 {
            throw PayloadZIPArchiveError.contentMismatch(
              "on-disk file truncated at \(onDiskURL.path)")
          }
          offset += readCount
        }
        guard expectedChunk.elementsEqual(observed) else {
          throw PayloadZIPArchiveError.contentMismatch(
            "installed content differs from payload for \(memberPath)")
        }
        hasher.update(data: expectedChunk)
        totalCompared += UInt64(expectedChunk.count)
      }
      // Verify on-disk file has no trailing bytes.
      var extraByte: UInt8 = 0
      let trailing = Darwin.read(fd, &extraByte, 1)
      guard trailing == 0, totalCompared == record.info.uncompressedSize else {
        throw PayloadZIPArchiveError.contentMismatch(
          "on-disk file length diverged for \(memberPath)")
      }
      return (totalCompared, Array(hasher.finalize()))
    }

    /// Creates a pull-based `ZIPMemberRawImageSource` carrying a module-minted
    /// `VerifiedPayloadContainerToken` bound to this verified archive descriptor.
    public func openRawImageSource(for memberPath: String) throws -> ZIPMemberRawImageSource {
      try verifyCurrentDescriptor()
      guard let record = recordsByPath[memberPath], !record.info.isDirectory else {
        throw PayloadZIPArchiveError.missingRequiredMember(memberPath)
      }
      let token = VerifiedPayloadContainerToken(
        containerSHA256: containerSHA256,
        memberPath: memberPath,
        expectedCRC32: record.info.crc32
      )
      return try ZIPMemberRawImageSource(
        fileDescriptor: fileHandle.fileDescriptor,
        totalArchiveSize: totalSizeBytes,
        record: record,
        containerAuthentication: token
      )
    }

    private func verifyCurrentDescriptor() throws {
      try Self.verifyDescriptor(
        fd: fileHandle.fileDescriptor,
        expectedSize: totalSizeBytes,
        expectedDeviceID: expectedDeviceID,
        expectedInode: expectedInode
      )
    }

    private func streamRecord(
      _ record: ZIPCentralDirectoryRecord,
      consumer: (Data) throws -> Void
    ) throws {
      do {
        try ZIPCentralDirectoryParser.streamMember(
          totalSize: totalSizeBytes,
          localHeaderOffset: record.localHeaderOffset,
          compressionMethod: record.compressionMethod,
          compressedSize: record.compressedSize,
          uncompressedSize: record.info.uncompressedSize,
          expectedCRC32: record.info.crc32,
          chunkSize: 1_048_576,
          readRange: { offset, length in
            try Self.preadExact(fd: self.fileHandle.fileDescriptor, offset: offset, length: length)
          },
          consumer: consumer
        )
      } catch let error as PayloadZIPArchiveError {
        throw error
      } catch {
        throw PayloadZIPArchiveError.invalidArchive(
          "failed streaming ZIP member \(record.info.path): \(error)")
      }
    }

    static func verifyDescriptor(
      fd: Int32,
      expectedSize: UInt64,
      expectedDeviceID: dev_t?,
      expectedInode: ino_t?
    ) throws {
      var st = stat()
      guard fstat(fd, &st) == 0 else {
        throw PayloadZIPArchiveError.ioFailed(operation: "fstat", errno: errno)
      }
      guard (st.st_mode & S_IFMT) == S_IFREG, UInt64(st.st_size) == expectedSize else {
        throw PayloadZIPArchiveError.artifactIdentityMismatch("artifact size or file type changed")
      }
      if let expectedDeviceID, st.st_dev != expectedDeviceID {
        throw PayloadZIPArchiveError.artifactIdentityMismatch("artifact device changed")
      }
      if let expectedInode, st.st_ino != expectedInode {
        throw PayloadZIPArchiveError.artifactIdentityMismatch("artifact inode changed")
      }
    }

    static func validateMemberPath(_ path: String, isDirectory: Bool) throws {
      guard !path.isEmpty,
        !path.hasPrefix("/"),
        !path.contains("\\"),
        !path.contains("\0")
      else {
        throw PayloadZIPArchiveError.unsafeMemberPath(path)
      }
      let trimmed = isDirectory && path.hasSuffix("/") ? String(path.dropLast()) : path
      guard !trimmed.isEmpty else {
        throw PayloadZIPArchiveError.unsafeMemberPath(path)
      }
      let components = trimmed.split(separator: "/", omittingEmptySubsequences: false)
      guard components.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }) else {
        throw PayloadZIPArchiveError.unsafeMemberPath(path)
      }
    }

    static func preadExact(fd: Int32, offset: UInt64, length: Int) throws -> Data {
      guard length >= 0 else {
        throw PayloadZIPArchiveError.invalidArchive("negative pread length")
      }
      if length == 0 { return Data() }
      var buffer = [UInt8](repeating: 0, count: length)
      var total = 0
      while total < length {
        let currentOffset = offset + UInt64(total)
        let n = buffer.withUnsafeMutableBytes { raw -> Int in
          guard let base = raw.baseAddress else { return -1 }
          return Darwin.pread(fd, base.advanced(by: total), length - total, off_t(currentOffset))
        }
        if n < 0 {
          if errno == EINTR { continue }
          throw PayloadZIPArchiveError.ioFailed(operation: "pread", errno: errno)
        }
        if n == 0 {
          throw PayloadZIPArchiveError.invalidArchive("unexpected EOF during pread")
        }
        total += n
      }
      return Data(buffer)
    }

    static func writeAll(fd: Int32, data: Data) throws {
      guard !data.isEmpty else { return }
      try data.withUnsafeBytes { raw in
        guard let base = raw.baseAddress else { return }
        var written = 0
        while written < raw.count {
          let n = Darwin.write(fd, base.advanced(by: written), raw.count - written)
          if n < 0 {
            if errno == EINTR { continue }
            throw PayloadZIPArchiveError.ioFailed(operation: "write", errno: errno)
          }
          if n == 0 {
            throw PayloadZIPArchiveError.ioFailed(operation: "write(0)", errno: EIO)
          }
          written += n
        }
      }
    }

    static func ensureDirectoryHierarchy(at url: URL, mode: mode_t) throws {
      let standardized = url.standardizedFileURL
      var isDir: ObjCBool = false
      if FileManager.default.fileExists(atPath: standardized.path, isDirectory: &isDir) {
        guard isDir.boolValue else {
          throw PayloadZIPArchiveError.ioFailed(
            operation: "mkdir(\(standardized.path))", errno: ENOTDIR)
        }
        return
      }
      let parent = standardized.deletingLastPathComponent()
      if parent.path != standardized.path {
        try ensureDirectoryHierarchy(at: parent, mode: mode)
      }
      if Darwin.mkdir(standardized.path, mode) != 0 {
        if errno == EEXIST {
          return
        }
        throw PayloadZIPArchiveError.ioFailed(
          operation: "mkdir(\(standardized.path))", errno: errno)
      }
      _ = Darwin.chmod(standardized.path, mode)
    }
  }

  /// Pull-based `RawImageSource` streaming a single ZIP member (STORE method 0
  /// or DEFLATE method 8) directly from an already-verified archive descriptor
  /// with constant memory and persistent decompression state across reads.
  public final class ZIPMemberRawImageSource: RawImageSource {
    private static let localFileSignature: UInt32 = 0x0403_4b50
    private static let inputChunkBytes = 256 * 1_024

    public let declaredSizeBytes: UInt64
    public let expectedCRC32: UInt32?
    public let expectedSHA256: SHA256Digest?
    public let containerAuthentication: VerifiedPayloadContainerToken?

    private let fileDescriptor: Int32
    private let compressionMethod: UInt16
    private var compressedCursor: UInt64
    private var compressedRemaining: UInt64
    private var uncompressedProduced: UInt64 = 0
    private var finished = false

    // Persistent DEFLATE state (only initialized for compressionMethod == 8).
    private var deflateInitialized = false
    private var stream = compression_stream(
      dst_ptr: UnsafeMutablePointer<UInt8>(bitPattern: 1)!,
      dst_size: 0,
      src_ptr: UnsafePointer<UInt8>(bitPattern: 1)!,
      src_size: 0,
      state: nil
    )
    private var inputBuffer = [UInt8]()
    private var inputOffset = 0

    init(
      fileDescriptor: Int32,
      totalArchiveSize: UInt64,
      record: ZIPCentralDirectoryRecord,
      expectedSHA256: SHA256Digest? = nil,
      containerAuthentication: VerifiedPayloadContainerToken? = nil
    ) throws {
      let (headerEnd, ov0) = record.localHeaderOffset.addingReportingOverflow(30)
      guard !ov0, headerEnd <= totalArchiveSize else {
        throw PayloadZIPArchiveError.invalidArchive("ZIP local file header out of bounds")
      }
      let localHeader = try PayloadZIPArchive.preadExact(
        fd: fileDescriptor,
        offset: record.localHeaderOffset,
        length: 30
      )
      let sig =
        UInt32(localHeader[0])
        | (UInt32(localHeader[1]) << 8)
        | (UInt32(localHeader[2]) << 16)
        | (UInt32(localHeader[3]) << 24)
      guard sig == Self.localFileSignature else {
        throw PayloadZIPArchiveError.invalidArchive("invalid ZIP local file header")
      }
      let nameLen = UInt64(UInt16(localHeader[26]) | (UInt16(localHeader[27]) << 8))
      let extraLen = UInt64(UInt16(localHeader[28]) | (UInt16(localHeader[29]) << 8))
      let (afterName, ov1) = headerEnd.addingReportingOverflow(nameLen)
      let (dataOffset, ov2) = afterName.addingReportingOverflow(extraLen)
      let (dataEnd, ov3) = dataOffset.addingReportingOverflow(record.compressedSize)
      guard !ov1, !ov2, !ov3, dataEnd <= totalArchiveSize else {
        throw PayloadZIPArchiveError.invalidArchive("ZIP member payload exceeds archive bounds")
      }
      guard record.compressionMethod == 0 || record.compressionMethod == 8 else {
        throw PayloadZIPArchiveError.invalidArchive(
          "unsupported ZIP compression method \(record.compressionMethod)")
      }
      if record.compressionMethod == 0 {
        guard record.compressedSize == record.info.uncompressedSize else {
          throw PayloadZIPArchiveError.invalidArchive("stored ZIP member size mismatch")
        }
      }

      self.fileDescriptor = fileDescriptor
      self.compressionMethod = record.compressionMethod
      self.compressedCursor = dataOffset
      self.compressedRemaining = record.compressedSize
      self.declaredSizeBytes = record.info.uncompressedSize
      self.expectedCRC32 = record.info.crc32
      self.expectedSHA256 = expectedSHA256
      self.containerAuthentication = containerAuthentication

      if record.compressionMethod == 8 {
        guard
          compression_stream_init(&stream, COMPRESSION_STREAM_DECODE, COMPRESSION_ZLIB)
            == COMPRESSION_STATUS_OK
        else {
          throw PayloadZIPArchiveError.invalidArchive("failed to initialize DEFLATE decoder")
        }
        deflateInitialized = true
      }
    }

    deinit {
      if deflateInitialized {
        compression_stream_destroy(&stream)
      }
    }

    public func read(maxBytes: Int) throws -> Data {
      guard maxBytes > 0 else { return Data() }
      if finished { return Data() }

      switch compressionMethod {
      case 0:
        if compressedRemaining == 0 {
          finished = true
          return Data()
        }
        let toRead = Int(min(UInt64(maxBytes), compressedRemaining))
        let chunk = try PayloadZIPArchive.preadExact(
          fd: fileDescriptor,
          offset: compressedCursor,
          length: toRead
        )
        compressedCursor += UInt64(chunk.count)
        compressedRemaining -= UInt64(chunk.count)
        uncompressedProduced += UInt64(chunk.count)
        if compressedRemaining == 0 {
          finished = true
        }
        return chunk

      case 8:
        var outBuffer = [UInt8](repeating: 0, count: maxBytes)
        var outProduced = 0
        while outProduced < maxBytes && !finished {
          if inputOffset >= inputBuffer.count && compressedRemaining > 0 {
            let toRead = Int(min(UInt64(Self.inputChunkBytes), compressedRemaining))
            let nextIn = try PayloadZIPArchive.preadExact(
              fd: fileDescriptor,
              offset: compressedCursor,
              length: toRead
            )
            compressedCursor += UInt64(nextIn.count)
            compressedRemaining -= UInt64(nextIn.count)
            inputBuffer = [UInt8](nextIn)
            inputOffset = 0
          }

          let availableIn = inputBuffer.count - inputOffset
          let flags: Int32 =
            (compressedRemaining == 0) ? Int32(COMPRESSION_STREAM_FINALIZE.rawValue) : 0
          let stepResult: (produced: Int, consumed: Int, status: compression_status) =
            outBuffer.withUnsafeMutableBytes { outRaw in
              let outBase = outRaw.bindMemory(to: UInt8.self).baseAddress!
              stream.dst_ptr = outBase.advanced(by: outProduced)
              stream.dst_size = maxBytes - outProduced

              if availableIn > 0 {
                return inputBuffer.withUnsafeBytes { inRaw in
                  let inBase = inRaw.bindMemory(to: UInt8.self).baseAddress!
                  stream.src_ptr = inBase.advanced(by: inputOffset)
                  stream.src_size = availableIn
                  let status = compression_stream_process(&stream, flags)
                  let consumed = availableIn - stream.src_size
                  let produced = (maxBytes - outProduced) - stream.dst_size
                  return (produced, consumed, status)
                }
              } else {
                stream.src_ptr = UnsafePointer<UInt8>(bitPattern: 1)!
                stream.src_size = 0
                let status = compression_stream_process(&stream, flags)
                let produced = (maxBytes - outProduced) - stream.dst_size
                return (produced, 0, status)
              }
            }

          inputOffset += stepResult.consumed
          outProduced += stepResult.produced
          uncompressedProduced += UInt64(stepResult.produced)

          guard uncompressedProduced <= declaredSizeBytes else {
            throw PayloadZIPArchiveError.invalidArchive(
              "DEFLATE member exceeded declared uncompressed size")
          }

          if stepResult.status == COMPRESSION_STATUS_END {
            finished = true
            break
          }
          guard stepResult.status == COMPRESSION_STATUS_OK else {
            throw PayloadZIPArchiveError.invalidArchive("DEFLATE decompression failed")
          }
          if stepResult.produced == 0 && stepResult.consumed == 0 && compressedRemaining == 0 {
            throw PayloadZIPArchiveError.invalidArchive("truncated DEFLATE stream")
          }
        }
        if outProduced == 0 && finished {
          guard uncompressedProduced == declaredSizeBytes else {
            throw PayloadZIPArchiveError.invalidArchive(
              "DEFLATE member truncated at \(uncompressedProduced) of \(declaredSizeBytes) bytes")
          }
          return Data()
        }
        return Data(outBuffer[0..<outProduced])

      default:
        throw PayloadZIPArchiveError.invalidArchive(
          "unsupported ZIP compression method \(compressionMethod)")
      }
    }
  }

  /// Streaming pure-Swift gzip + POSIX/PAX tar reader used exclusively to read
  /// `./boot/m1n1.bin` into memory from the verified `engine` archive descriptor
  /// when `Stage1BootStrategy == .legacyM1N1` (zero subprocesses, zero disk
  /// extraction).
  public enum GzipTarMemberReader {
    public static let defaultMaximumMemberBytes = 16 * 1_024 * 1_024

    public static func readRegularMember(
      matching candidateNames: Set<String>,
      from verifiedHandle: VerifiedImportedArtifactHandle,
      maximumMemberBytes: Int = defaultMaximumMemberBytes
    ) throws -> Data {
      try PayloadZIPArchive.verifyDescriptor(
        fd: verifiedHandle.fileHandle.fileDescriptor,
        expectedSize: verifiedHandle.sizeBytes,
        expectedDeviceID: verifiedHandle.deviceID,
        expectedInode: verifiedHandle.inode
      )
      return try readRegularMember(
        matching: candidateNames,
        fileDescriptor: verifiedHandle.fileHandle.fileDescriptor,
        totalSizeBytes: verifiedHandle.sizeBytes,
        maximumMemberBytes: maximumMemberBytes
      )
    }

    public static func readRegularMember(
      matching candidateNames: Set<String>,
      fileDescriptor: Int32,
      totalSizeBytes: UInt64,
      maximumMemberBytes: Int = defaultMaximumMemberBytes
    ) throws -> Data {
      let normalizedTargets = Set(candidateNames.map(normalizeTarPath))
      var zStream = z_stream()
      let initStatus = inflateInit2_(
        &zStream,
        16 + MAX_WBITS,
        ZLIB_VERSION,
        Int32(MemoryLayout<z_stream>.size)
      )
      guard initStatus == Z_OK else {
        throw PayloadZIPArchiveError.invalidArchive("zlib inflateInit2 failed (\(initStatus))")
      }
      defer { inflateEnd(&zStream) }

      var compressedOffset: UInt64 = 0
      var inChunk = [UInt8]()
      var inPos = 0
      var streamEOF = false

      var tarBuffer = Data()
      var tarReadOffset = 0

      func compactBufferIfNeeded() {
        if tarReadOffset >= 262_144 {
          tarBuffer.removeSubrange(0..<tarReadOffset)
          tarReadOffset = 0
        }
      }

      func ensureBuffered(_ needed: Int) throws -> Bool {
        compactBufferIfNeeded()
        while (tarBuffer.count - tarReadOffset) < needed {
          if streamEOF { return false }
          if inPos >= inChunk.count {
            if compressedOffset >= totalSizeBytes {
              return false
            }
            let toRead = Int(min(UInt64(131_072), totalSizeBytes - compressedOffset))
            let data = try PayloadZIPArchive.preadExact(
              fd: fileDescriptor,
              offset: compressedOffset,
              length: toRead
            )
            compressedOffset += UInt64(data.count)
            inChunk = [UInt8](data)
            inPos = 0
          }
          var outChunk = [UInt8](repeating: 0, count: 131_072)
          let remainingIn = inChunk.count - inPos
          let inflateOutcome: (status: Int32, produced: Int, consumed: Int) =
            outChunk.withUnsafeMutableBytes { outRaw in
              let outBase = outRaw.bindMemory(to: Bytef.self).baseAddress!
              zStream.next_out = outBase
              zStream.avail_out = uInt(outRaw.count)
              return inChunk.withUnsafeMutableBytes { inRaw in
                let inBase = inRaw.bindMemory(to: Bytef.self).baseAddress!
                zStream.next_in = inBase.advanced(by: inPos)
                zStream.avail_in = uInt(remainingIn)
                let status = zlib.inflate(&zStream, Z_NO_FLUSH)
                let consumed = remainingIn - Int(zStream.avail_in)
                let produced = outRaw.count - Int(zStream.avail_out)
                return (status, produced, consumed)
              }
            }
          inPos += inflateOutcome.consumed
          if inflateOutcome.produced > 0 {
            tarBuffer.append(contentsOf: outChunk[0..<inflateOutcome.produced])
          }
          if inflateOutcome.status == Z_STREAM_END {
            streamEOF = true
            break
          }
          guard inflateOutcome.status == Z_OK else {
            throw PayloadZIPArchiveError.invalidArchive(
              "gzip inflate failed (\(inflateOutcome.status))")
          }
        }
        return (tarBuffer.count - tarReadOffset) >= needed
      }

      func consumeExact(_ count: Int) throws -> Data {
        guard try ensureBuffered(count) else {
          throw PayloadZIPArchiveError.invalidArchive("unexpected EOF in tar stream")
        }
        let slice = tarBuffer.subdata(in: tarReadOffset..<(tarReadOffset + count))
        tarReadOffset += count
        return slice
      }

      func skipExact(_ count: UInt64) throws {
        var remaining = count
        while remaining > 0 {
          let step = Int(min(remaining, UInt64(262_144)))
          guard try ensureBuffered(step) else {
            throw PayloadZIPArchiveError.invalidArchive("unexpected EOF while skipping tar payload")
          }
          tarReadOffset += step
          remaining -= UInt64(step)
        }
      }

      var pendingPAXPath: String?
      var pendingPAXSize: UInt64?
      var pendingGNULongName: String?

      while try ensureBuffered(512) {
        let header = try consumeExact(512)
        if header.allSatisfy({ $0 == 0 }) {
          break
        }
        let typeFlag = header[156]
        let baseName = parseCString(header.subdata(in: 0..<100))
        let prefix = parseCString(header.subdata(in: 345..<500))
        let headerPath = prefix.isEmpty ? baseName : "\(prefix)/\(baseName)"
        let rawSize = try parseTarSize(header.subdata(in: 124..<136))
        let effectiveSize = pendingPAXSize ?? rawSize
        let paddedSize = ((effectiveSize + 511) / 512) * 512

        // PAX extended header ('x') or global ('g')
        if typeFlag == UInt8(ascii: "x") || typeFlag == UInt8(ascii: "g") {
          guard rawSize <= 1_048_576 else {
            throw PayloadZIPArchiveError.invalidArchive("oversized PAX header")
          }
          let paxData = try consumeExact(Int(rawSize))
          if paddedSize > rawSize {
            try skipExact(paddedSize - rawSize)
          }
          if typeFlag == UInt8(ascii: "x") {
            let parsed = parsePAXRecords(paxData)
            if let path = parsed["path"] { pendingPAXPath = path }
            if let sizeStr = parsed["size"], let parsedSize = UInt64(sizeStr) {
              pendingPAXSize = parsedSize
            }
          }
          continue
        }

        // GNU long name ('L')
        if typeFlag == UInt8(ascii: "L") {
          guard rawSize <= 65_536 else {
            throw PayloadZIPArchiveError.invalidArchive("oversized GNU longname header")
          }
          let nameData = try consumeExact(Int(rawSize))
          if paddedSize > rawSize {
            try skipExact(paddedSize - rawSize)
          }
          pendingGNULongName = parseCString(nameData)
          continue
        }

        let effectivePath = pendingPAXPath ?? pendingGNULongName ?? headerPath
        pendingPAXPath = nil
        pendingPAXSize = nil
        pendingGNULongName = nil

        let isRegular = typeFlag == 0 || typeFlag == UInt8(ascii: "0")
        if isRegular && normalizedTargets.contains(normalizeTarPath(effectivePath)) {
          guard effectiveSize > 0, effectiveSize <= UInt64(maximumMemberBytes) else {
            throw PayloadZIPArchiveError.memberTooLarge(
              member: effectivePath,
              sizeBytes: effectiveSize,
              limitBytes: maximumMemberBytes
            )
          }
          return try consumeExact(Int(effectiveSize))
        }

        try skipExact(paddedSize)
      }

      throw PayloadZIPArchiveError.missingTarMember(
        candidateNames.sorted().joined(separator: " / "))
    }

    private static func normalizeTarPath(_ path: String) -> String {
      var value = path
      while value.hasPrefix("./") {
        value.removeFirst(2)
      }
      return value
    }

    private static func parseCString(_ data: Data) -> String {
      let bytes = data.prefix { $0 != 0 }
      return String(decoding: bytes, as: UTF8.self)
    }

    private static func parseTarSize(_ data: Data) throws -> UInt64 {
      if let first = data.first, (first & 0x80) != 0 {
        // Base-256 big-endian tar integer
        var value: UInt64 = 0
        for (index, byte) in data.enumerated() {
          let masked = index == 0 ? (byte & 0x7F) : byte
          if value > (UInt64.max >> 8) {
            throw PayloadZIPArchiveError.invalidArchive("tar size overflow")
          }
          value = (value << 8) | UInt64(masked)
        }
        return value
      }
      let text = parseCString(data).trimmingCharacters(in: CharacterSet(charactersIn: " \0"))
      if text.isEmpty { return 0 }
      guard let parsed = UInt64(text, radix: 8) else {
        throw PayloadZIPArchiveError.invalidArchive("invalid octal tar size: \(text)")
      }
      return parsed
    }

    private static func parsePAXRecords(_ data: Data) -> [String: String] {
      var result = [String: String]()
      var cursor = 0
      let bytes = [UInt8](data)
      while cursor < bytes.count {
        guard let spaceIndex = bytes[cursor...].firstIndex(of: 0x20) else { break }
        let lenStr = String(decoding: bytes[cursor..<spaceIndex], as: UTF8.self)
        guard let recordLen = Int(lenStr), recordLen > 0, cursor + recordLen <= bytes.count else {
          break
        }
        let bodyStart = spaceIndex + 1
        let bodyEnd = cursor + recordLen
        let trimmedEnd = (bodyEnd > bodyStart && bytes[bodyEnd - 1] == 0x0A) ? bodyEnd - 1 : bodyEnd
        let body = String(decoding: bytes[bodyStart..<trimmedEnd], as: UTF8.self)
        if let eq = body.firstIndex(of: "=") {
          let key = String(body[..<eq])
          let value = String(body[body.index(after: eq)...])
          result[key] = value
        }
        cursor += recordLen
      }
      return result
    }
  }
#endif
