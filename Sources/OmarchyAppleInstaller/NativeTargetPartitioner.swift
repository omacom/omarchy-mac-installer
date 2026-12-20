#if os(macOS)
  import Darwin
  import Foundation

  /// Approved candidate kind for `NativeTargetPartitioner`.
  public enum TargetPartitionCandidateKind: Equatable, Sendable {
    case resize(sourceIdentifier: String, minimumContainerBytes: UInt64)
    case free(afterIdentifier: String)
  }

  /// Filesystem formatting instruction for one OS partition created after the
  /// APFS stub.
  public enum OSPartitionFormat: Equatable, Sendable {
    case none
    case fat32(volumeID: String? = nil)
  }

  /// Preboot / primary-OS state used to determine conservatively whether
  /// `check_cur_os()` / intermediate checks might invoke `updatePreboot`
  /// (`omarchy_asahi.py:2061-2074`).
  public struct PrebootMutationContext: Equatable, Sendable {
    public let hasPrimaryOS: Bool
    public let bootMode: String?
    public let authenticatedOwner: String?
    public let prebootAdminUsers: [String]?

    public init(
      hasPrimaryOS: Bool,
      bootMode: String?,
      authenticatedOwner: String?,
      prebootAdminUsers: [String]?
    ) {
      self.hasPrimaryOS = hasPrimaryOS
      self.bootMode = bootMode
      self.authenticatedOwner = authenticatedOwner
      self.prebootAdminUsers = prebootAdminUsers
    }

    /// Conservative default assuming Preboot might mutate unless proven safe.
    public static let conservative = PrebootMutationContext(
      hasPrimaryOS: true,
      bootMode: nil,
      authenticatedOwner: nil,
      prebootAdminUsers: nil
    )

    /// Exact port of `AsahiStage1Adapter._check_cur_os_may_mutate_preboot`
    /// (`omarchy_asahi.py:2061-2074`).
    public var mayMutatePreboot: Bool {
      guard hasPrimaryOS else { return false }
      guard let admins = prebootAdminUsers, !admins.isEmpty, admins != ["_mbsetupuser"] else {
        return true
      }
      if bootMode == "macOS" {
        guard let owner = authenticatedOwner else { return true }
        return !admins.contains(owner)
      }
      return bootMode == nil
    }
  }

  /// Specification for one partition created inside the approved OS extent
  /// after the APFS stub (exact parity with `Engine/installer_data.json`,
  /// `.28/osinstall.py`, and `omarchy_asahi.py:2905-2929,2969-2978`).
  public struct OSPartitionSpec: Equatable, Sendable {
    public static let defaultEFISizeBytes: UInt64 = 524_288_000  // 500 MiB (installer_data.json)
    public static let defaultEFIVolumeID = "0x4f4d5801"
    public static let defaultBootSizeBytes: UInt64 = 2_147_483_648  // 2 GiB (installer_data.json)
    public static let defaultRootMinimumSizeBytes: UInt64 = 34_359_738_368  // 32 GiB

    public let role: PreWritePartitionRole
    public let name: String
    /// Partition type passed to `diskutil addPartition` as `%\(partitionType)%`
    /// (for example `"EFI"` or `"Linux"`).
    public let partitionType: String
    /// Expected GPT `Content` value reported by `diskutil info -plist` after
    /// creation (for example `"EFI"` or `"Linux Filesystem"`).
    public let expectedContentTypes: Set<String>
    public let sizeBytes: UInt64
    public let expand: Bool
    public let format: OSPartitionFormat
    public let expectedImageSHA256: SHA256Digest?
    public let minimumImageBytes: UInt64?

    public init(
      role: PreWritePartitionRole,
      name: String,
      partitionType: String,
      expectedContentTypes: Set<String>,
      sizeBytes: UInt64,
      expand: Bool = false,
      format: OSPartitionFormat = .none,
      expectedImageSHA256: SHA256Digest? = nil,
      minimumImageBytes: UInt64? = nil
    ) {
      self.role = role
      self.name = name
      self.partitionType = partitionType
      self.expectedContentTypes = expectedContentTypes
      self.sizeBytes = sizeBytes
      self.expand = expand
      self.format = format
      self.expectedImageSHA256 = expectedImageSHA256
      self.minimumImageBytes = minimumImageBytes
    }

    /// Standard Omarchy 3-partition layout after the APFS stub matching
    /// `Engine/installer_data.json`: FAT32 EFI (`524,288,000 B`, `0x4f4d5801`,
    /// FAT label `EFI - Omarc` / `EFI - OMARC`), Linux Boot (`2,147,483,648 B`),
    /// and expandable Linux Root (`34,359,738,368 B`).
    public static func omarchyDefaultLayout(
      efiSizeBytes: UInt64 = defaultEFISizeBytes,
      bootSizeBytes: UInt64 = defaultBootSizeBytes,
      rootMinimumSizeBytes: UInt64 = defaultRootMinimumSizeBytes,
      efiVolumeID: String? = defaultEFIVolumeID,
      expectedBootSHA256: SHA256Digest? = nil,
      expectedRootSHA256: SHA256Digest? = nil,
      minimumBootImageBytes: UInt64? = nil,
      minimumRootImageBytes: UInt64? = nil
    ) -> [OSPartitionSpec] {
      [
        OSPartitionSpec(
          role: .efi,
          name: "EFI",
          partitionType: "EFI",
          expectedContentTypes: ["EFI", "EFI System Partition"],
          sizeBytes: efiSizeBytes,
          expand: false,
          format: .fat32(volumeID: efiVolumeID)
        ),
        OSPartitionSpec(
          role: .boot,
          name: "Boot",
          partitionType: "Linux",
          expectedContentTypes: ["Linux Filesystem"],
          sizeBytes: bootSizeBytes,
          expand: false,
          format: .none,
          expectedImageSHA256: expectedBootSHA256,
          minimumImageBytes: minimumBootImageBytes
        ),
        OSPartitionSpec(
          role: .root,
          name: "Root",
          partitionType: "Linux",
          expectedContentTypes: ["Linux Filesystem"],
          sizeBytes: rootMinimumSizeBytes,
          expand: true,
          format: .none,
          expectedImageSHA256: expectedRootSHA256,
          minimumImageBytes: minimumRootImageBytes
        ),
      ]
    }

    /// Derives OS name and partition specs directly from validated
    /// `installer_data.json` metadata (matching `omarchy_asahi.py:2905-2929,2969-2978`).
    public static func fromInstallerMetadata(
      _ data: Data,
      expectedBootSHA256: SHA256Digest? = nil,
      expectedRootSHA256: SHA256Digest? = nil,
      minimumBootImageBytes: UInt64? = nil,
      minimumRootImageBytes: UInt64? = nil
    ) throws -> (osName: String, partitions: [OSPartitionSpec]) {
      guard let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
        Set(root.keys) == ["os_list"],
        let osList = root["os_list"] as? [[String: Any]]
      else {
        throw TargetPartitioningError.invalidPlan("invalid installer metadata root")
      }
      let targets = osList.filter { $0["omarchy_target"] as? String == "apple-silicon-full-os" }
      guard targets.count == 1, let template = targets.first else {
        throw TargetPartitioningError.invalidPlan(
          "metadata must contain exactly one Omarchy full-OS target"
        )
      }
      guard let osName = template["default_os_name"] as? String,
        !osName.isEmpty, osName.count <= 80, !osName.contains("/"),
        let rawPartitions = template["partitions"] as? [[String: Any]],
        rawPartitions.count == 3
      else {
        throw TargetPartitioningError.invalidPlan("invalid Omarchy full-OS metadata")
      }

      let efi = rawPartitions[0]
      let boot = rawPartitions[1]
      let rootPart = rawPartitions[2]

      guard efi["name"] as? String == "EFI",
        efi["type"] as? String == "EFI",
        efi["source"] as? String == "esp",
        efi["image"] == nil,
        (efi["expand"] as? Bool ?? false) == false,
        efi["format"] as? String == "fat",
        efi["copy_firmware"] as? Bool == true,
        efi["copy_installer_data"] as? Bool == true,
        let efiSizeString = efi["size"] as? String
      else {
        throw TargetPartitioningError.invalidPlan("invalid Omarchy ESP metadata")
      }
      let efiVolumeID: String?
      if let rawVolID = efi["volume_id"] {
        guard let str = rawVolID as? String,
          TargetPartitionCommandBuilder.isValidFAT32VolumeID(str)
        else {
          throw TargetPartitioningError.invalidPlan("invalid ESP volume_id in metadata")
        }
        efiVolumeID = str
      } else {
        efiVolumeID = nil
      }

      guard boot["name"] as? String == "Boot",
        boot["type"] as? String == "Linux",
        boot["source"] == nil,
        boot["image"] as? String == "boot.img",
        (boot["expand"] as? Bool ?? false) == false,
        let bootSizeString = boot["size"] as? String
      else {
        throw TargetPartitioningError.invalidPlan("invalid Omarchy Boot partition metadata")
      }

      guard rootPart["name"] as? String == "Root",
        rootPart["type"] as? String == "Linux",
        rootPart["source"] == nil,
        rootPart["image"] as? String == "root.img",
        rootPart["expand"] as? Bool == true,
        let rootSizeString = rootPart["size"] as? String
      else {
        throw TargetPartitioningError.invalidPlan("invalid Omarchy Root partition metadata")
      }

      let efiSize = try parsePartitionSize(efiSizeString)
      let bootSize = try parsePartitionSize(bootSizeString)
      let rootSize = try parsePartitionSize(rootSizeString)

      if let minBoot = minimumBootImageBytes {
        guard minBoot > 0, minBoot % NativeRawPartitionWriter.blockAlignmentBytes == 0,
          minBoot <= bootSize
        else {
          throw TargetPartitioningError.invalidPlan(
            "boot.img size violates Boot partition capacity")
        }
      }
      if let minRoot = minimumRootImageBytes {
        guard minRoot > 0, minRoot % NativeRawPartitionWriter.blockAlignmentBytes == 0,
          minRoot <= rootSize
        else {
          throw TargetPartitioningError.invalidPlan(
            "root.img size violates Root partition capacity")
        }
      }

      return (
        osName: osName,
        partitions: omarchyDefaultLayout(
          efiSizeBytes: efiSize,
          bootSizeBytes: bootSize,
          rootMinimumSizeBytes: rootSize,
          efiVolumeID: efiVolumeID,
          expectedBootSHA256: expectedBootSHA256,
          expectedRootSHA256: expectedRootSHA256,
          minimumBootImageBytes: minimumBootImageBytes,
          minimumRootImageBytes: minimumRootImageBytes
        )
      )
    }

    /// Parses upstream `asahi-installer` size strings (`"524288000B"`, `"500MB"`,
    /// `"2GiB"`, etc., exact port of `.28/util.py:26-38`).
    public static func parsePartitionSize(_ raw: String) throws -> UInt64 {
      var normalized = raw.uppercased().replacingOccurrences(of: " ", with: "")
      guard !normalized.isEmpty else {
        throw TargetPartitioningError.invalidPlan("empty partition size string")
      }
      var base: UInt64 = 1000
      if normalized.count >= 2 {
        let secondLast = normalized[normalized.index(normalized.endIndex, offsetBy: -2)]
        if secondLast == "I" {
          base = 1024
          normalized.remove(at: normalized.index(normalized.endIndex, offsetBy: -2))
        }
      }
      let suffixes: [(String, Int)] = [
        ("TB", 4), ("GB", 3), ("MB", 2), ("KB", 1), ("B", 0), ("", 0),
      ]
      for (suffix, power) in suffixes where normalized.hasSuffix(suffix) {
        let numberPart = String(normalized.dropLast(suffix.count))
        guard !numberPart.isEmpty else {
          throw TargetPartitioningError.invalidPlan("invalid partition size \(raw)")
        }
        var multiplier: UInt64 = 1
        for _ in 0..<power {
          let (next, overflow) = multiplier.multipliedReportingOverflow(by: base)
          guard !overflow else {
            throw TargetPartitioningError.invalidPlan("partition size multiplier overflow")
          }
          multiplier = next
        }
        if let exactInt = UInt64(numberPart) {
          let (bytes, overflow) = exactInt.multipliedReportingOverflow(by: multiplier)
          guard !overflow, bytes > 0 else {
            throw TargetPartitioningError.invalidPlan("partition size out of range: \(raw)")
          }
          return bytes
        }
        if let decimal = Double(numberPart), decimal.isFinite, decimal > 0 {
          let scaled = decimal * Double(multiplier)
          guard scaled.isFinite, scaled >= 1, scaled < Double(UInt64.max) else {
            throw TargetPartitioningError.invalidPlan("partition size out of range: \(raw)")
          }
          return UInt64(scaled)
        }
        throw TargetPartitioningError.invalidPlan("invalid partition size \(raw)")
      }
      throw TargetPartitioningError.invalidPlan("invalid partition size \(raw)")
    }
  }

  /// Approved target-partitioning plan verified before any disk mutation.
  public struct TargetPartitionPlan: Equatable, Sendable {
    public let planDigest: String
    public let storeIdentifier: String
    public let candidateKind: TargetPartitionCandidateKind
    public let offsetBytes: UInt64
    public let lengthBytes: UInt64
    public let stubSizeBytes: UInt64
    public let osName: String
    public let osPartitions: [OSPartitionSpec]

    public init(
      planDigest: String,
      storeIdentifier: String,
      candidateKind: TargetPartitionCandidateKind,
      offsetBytes: UInt64,
      lengthBytes: UInt64,
      stubSizeBytes: UInt64,
      osName: String = "Omarchy",
      osPartitions: [OSPartitionSpec] = OSPartitionSpec.omarchyDefaultLayout()
    ) {
      self.planDigest = planDigest
      self.storeIdentifier = storeIdentifier
      self.candidateKind = candidateKind
      self.offsetBytes = offsetBytes
      self.lengthBytes = lengthBytes
      self.stubSizeBytes = stubSizeBytes
      self.osName = osName
      self.osPartitions = osPartitions
    }
  }

  /// Live snapshot of a target physical disk's partitions and APFS containers.
  public struct LiveTargetDiskState: Equatable, Sendable {
    public let storeIdentifier: String
    public let diskSizeBytes: UInt64
    public let partitions: [StoragePartition]
    public let containers: [StorageAPFSContainer]

    public init(
      storeIdentifier: String,
      diskSizeBytes: UInt64,
      partitions: [StoragePartition],
      containers: [StorageAPFSContainer]
    ) {
      self.storeIdentifier = storeIdentifier
      self.diskSizeBytes = diskSizeBytes
      self.partitions = partitions.sorted { $0.offsetBytes < $1.offsetBytes }
      self.containers = containers
    }

    public func container(forPhysicalStore identifier: String) -> StorageAPFSContainer? {
      containers.first { $0.physicalStoreIdentifier == identifier }
    }

    public var usableGPTRange: (start: UInt64, end: UInt64)? {
      let header = StorageTopology.gptHeaderReserveBytes
      let backup = StorageTopology.gptBackupReserveBytes
      guard diskSizeBytes > header + backup else { return nil }
      let rawEnd = diskSizeBytes - backup
      let alignedEnd = rawEnd - (rawEnd % StorageTopology.gptUsableEndAlignmentBytes)
      guard alignedEnd > header else { return nil }
      return (header, alignedEnd)
    }

    /// Ordered partitions interleaved with synthesized free-space segments
    /// larger than `StorageTopology.freeSpaceThresholdBytes` (16 MiB), matching
    /// upstream `DiskUtil.get_partitions`.
    public var diskSegments: [StorageDiskSegment] {
      guard let range = usableGPTRange else {
        return partitions.map { .partition($0) }
      }
      var segments = [StorageDiskSegment]()
      var cursor = range.start
      var previousIdentifier = storeIdentifier
      for partition in partitions {
        if partition.offsetBytes > cursor,
          partition.offsetBytes - cursor > StorageTopology.freeSpaceThresholdBytes
        {
          segments.append(
            .freeSpace(
              afterIdentifier: previousIdentifier,
              offsetBytes: cursor,
              sizeBytes: partition.offsetBytes - cursor
            )
          )
        }
        segments.append(.partition(partition))
        previousIdentifier = partition.identifier
        let end = partition.offsetBytes.addingReportingOverflow(partition.sizeBytes)
        if !end.overflow, end.partialValue > cursor {
          cursor = end.partialValue
        }
      }
      if range.end > cursor,
        range.end - cursor > StorageTopology.freeSpaceThresholdBytes
      {
        segments.append(
          .freeSpace(
            afterIdentifier: previousIdentifier,
            offsetBytes: cursor,
            sizeBytes: range.end - cursor
          )
        )
      }
      return segments
    }
  }

  /// Immutable pre-mutation disk snapshot produced by `NativeTargetPartitioner.preflight`
  /// and required to bracket intermediate checks before any mutation starts.
  public struct TargetPartitionSnapshot: Equatable, Sendable {
    public struct Row: Equatable, Sendable {
      public let identifier: String
      public let isFree: Bool
      public let contentType: String?
      public let offsetBytes: UInt64
      public let sizeBytes: UInt64
      public let partitionUUID: String?
      public let containerUUID: String?
      public let capacityCeilingBytes: UInt64?
    }

    public let planDigest: String
    public let rows: [Row]
    let verifiedByPreflight: Bool

    init(planDigest: String, state: LiveTargetDiskState, verifiedByPreflight: Bool) {
      self.planDigest = planDigest
      self.verifiedByPreflight = verifiedByPreflight
      self.rows = state.diskSegments.map { segment in
        switch segment {
        case .freeSpace(let after, let offset, let size):
          return Row(
            identifier: after,
            isFree: true,
            contentType: nil,
            offsetBytes: offset,
            sizeBytes: size,
            partitionUUID: nil,
            containerUUID: nil,
            capacityCeilingBytes: nil
          )
        case .partition(let part):
          let container = state.container(forPhysicalStore: part.identifier)
          let normalizedPartUUID = NativeRawPartitionWriter.canonicalUUID(
            part.uuid,
            uppercase: true
          )
          let normalizedContainerUUID = container.flatMap {
            NativeRawPartitionWriter.canonicalUUID($0.containerUUID, uppercase: true)
          }
          return Row(
            identifier: part.identifier,
            isFree: false,
            contentType: part.contentType,
            offsetBytes: part.offsetBytes,
            sizeBytes: part.sizeBytes,
            partitionUUID: normalizedPartUUID,
            containerUUID: normalizedContainerUUID,
            capacityCeilingBytes: container?.capacityCeilingBytes
          )
        }
      }
    }
  }

  /// Exact 1 MiB-aligned allocation computed for one OS partition.
  public struct PlannedOSPartitionAllocation: Equatable, Sendable {
    public let spec: OSPartitionSpec
    public let allocatedSizeBytes: UInt64
    public let fatVolumeLabel: String?

    public init(
      spec: OSPartitionSpec,
      allocatedSizeBytes: UInt64,
      fatVolumeLabel: String?
    ) {
      self.spec = spec
      self.allocatedSizeBytes = allocatedSizeBytes
      self.fatVolumeLabel = fatVolumeLabel
    }
  }

  /// Result of `NativeTargetPartitioner.prepareTarget`.
  public struct PreparedStubTarget: Equatable, Sendable {
    public let planDigest: String
    public let partition: StoragePartition
    public let targetEvidenceJSON: Data

    public init(planDigest: String, partition: StoragePartition, targetEvidenceJSON: Data) {
      self.planDigest = planDigest
      self.partition = partition
      self.targetEvidenceJSON = targetEvidenceJSON
    }
  }

  /// Complete partitioned target layout with its mandatory removal-compatible
  /// pre-write receipt persisted BEFORE any image population.
  public struct PartitionedTargetLayout: Equatable, Sendable {
    public let stub: StoragePartition
    public let efi: StoragePartition
    public let boot: StoragePartition
    public let root: StoragePartition
    public let receipt: PreWritePartitionReceipt

    public var allPartitions: [StoragePartition] {
      [stub, efi, boot, root]
    }
  }

  /// Mutating stage at which `diskutil` / `newfs_msdos` / receipt persistence failed.
  public enum TargetMutationStage: Equatable, Sendable {
    case preflight
    case betweenChecks
    case resizeContainer(partitionIdentifier: String, newSizeBytes: UInt64)
    case addStubPartition(afterIdentifier: String, sizeBytes: UInt64)
    case verifyCreatedStub
    case addOSPartition(name: String, afterIdentifier: String, sizeBytes: UInt64)
    case formatFAT32(partitionIdentifier: String, volumeLabel: String)
    case recordPreWriteReceipt
  }

  /// Diagnostic and safety errors from `NativeTargetPartitioner`.
  public enum TargetPartitioningError: Error, Equatable, Sendable {
    case invalidPlan(String)
    case primaryOSUnavailable
    case unverifiedPreflightSnapshot
    case approvedExtentTooSmall(available: UInt64, required: UInt64)
    case missingAPFSContainer(partitionIdentifier: String)
    case invalidAPFSContainerUUID(partitionIdentifier: String)
    case trappedAPFSContainer(
      partitionIdentifier: String,
      ceilingBytes: UInt64,
      partitionSizeBytes: UInt64
    )
    case sourcePartitionMissingOrAmbiguous(identifier: String)
    case approvedSourceGeometryChanged(
      sourceIdentifier: String,
      expectedOffset: UInt64,
      actualOffset: UInt64
    )
    case freeExtentMissingOrAmbiguous(offsetBytes: UInt64, requiredLengthBytes: UInt64)
    case resizeLimitsUnavailable(partitionIdentifier: String)
    case resizeContainerSizeDrift(
      partitionIdentifier: String,
      expectedSizeBytes: UInt64,
      reportedSizeBytes: UInt64
    )
    case resizeWouldCrossPlanMinimum(requestedBytes: UInt64, planMinimumBytes: UInt64)
    case resizeWouldCrossLiveMinimum(
      requestedBytes: UInt64,
      minimumPreferredBytes: UInt64,
      minimumNoGuardBytes: UInt64?
    )
    case geometryDriftBeforeMutation
    case preparedStubVerificationFailed(String)
    case createdPartitionVerificationFailed(name: String, reason: String)
    case preMutationCheckFailed(
      stage: TargetMutationStage,
      detail: String,
      cleanAbort: Bool
    )
    case mutationFailedAfterStart(
      stage: TargetMutationStage,
      detail: String,
      createdPartitionsSoFar: [StoragePartition]
    )
  }

  /// Injectable command runner for `NativeTargetPartitioner` so all unit tests
  /// run deterministically without mutating any real disk.
  public protocol TargetPartitionCommandRunning: Sendable {
    func readLiveDiskState(storeIdentifier: String) throws -> LiveTargetDiskState
    func readResizeLimits(partitionIdentifier: String) throws -> APFSResizeLimits
    func resizeAPFSContainer(partitionIdentifier: String, newSizeBytes: UInt64) throws
    func addPartition(
      afterIdentifier: String,
      filesystem: String,
      label: String,
      sizeBytes: UInt64
    ) throws
    func formatFAT32(
      partitionIdentifier: String,
      volumeLabel: String,
      volumeID: String?
    ) throws
  }

  /// Pure command-argument builder for `diskutil` and `newfs_msdos` mutations,
  /// ensuring safe validated arguments and exact parity with upstream
  /// `.28/diskutil.py` + `.28/osinstall.py` + `Engine/installer_data.json`.
  public enum TargetPartitionCommandBuilder {
    private static let partitionOrWholeDiskPattern = #"\Adisk[0-9]+(s[0-9]+)?\z"#
    private static let fatVolumeIDPattern = #"\A(?:0[xX])?[0-9A-Fa-f]{1,8}\z"#

    public static func isValidFAT32VolumeID(_ volumeID: String) -> Bool {
      volumeID.range(of: fatVolumeIDPattern, options: .regularExpression) != nil
    }

    public static func resizeContainerArguments(
      partitionIdentifier: String,
      newSizeBytes: UInt64
    ) throws -> [String] {
      guard NativeRawPartitionWriter.isValidPartitionIdentifier(partitionIdentifier),
        newSizeBytes > 0
      else {
        throw TargetPartitioningError.invalidPlan("invalid resizeContainer arguments")
      }
      return ["apfs", "resizeContainer", partitionIdentifier, String(newSizeBytes)]
    }

    public static func addPartitionArguments(
      afterIdentifier: String,
      filesystem: String,
      label: String,
      sizeBytes: UInt64
    ) throws -> [String] {
      guard isValidPartitionOrWholeDiskIdentifier(afterIdentifier),
        !filesystem.isEmpty,
        !label.isEmpty,
        sizeBytes > 0
      else {
        throw TargetPartitioningError.invalidPlan("invalid addPartition arguments")
      }
      return ["addPartition", afterIdentifier, filesystem, label, String(sizeBytes)]
    }

    public static func formatFAT32Arguments(
      partitionIdentifier: String,
      volumeLabel: String,
      volumeID: String?
    ) throws -> [String] {
      guard NativeRawPartitionWriter.isValidPartitionIdentifier(partitionIdentifier),
        !volumeLabel.isEmpty,
        volumeLabel.utf8.count <= 11
      else {
        throw TargetPartitioningError.invalidPlan("invalid newfs_msdos arguments")
      }
      var args = ["-F", "32", "-v", volumeLabel]
      if let volumeID {
        guard isValidFAT32VolumeID(volumeID) else {
          throw TargetPartitioningError.invalidPlan("invalid FAT32 volume_id")
        }
        args.append(contentsOf: ["-I", volumeID])
      }
      args.append("/dev/r\(partitionIdentifier)")
      return args
    }

    /// Cleans a FAT32 volume label with exact parity to `.28/osinstall.py:97-101`:
    /// strips forbidden FAT characters, applies NFKD ASCII normalization, and
    /// truncates to 11 ASCII characters.
    public static func cleanedFAT32VolumeLabel(partitionName: String, osName: String) throws
      -> String
    {
      let raw = "\(partitionName) - \(osName)"
      let forbidden = Set<Character>("*?/\\|,;:+=<>[]\"")
      let filtered = String(raw.filter { !forbidden.contains($0) })
      let normalized = filtered.decomposedStringWithCompatibilityMapping
      let ascii = String(normalized.unicodeScalars.filter(\.isASCII).map(Character.init))
      let truncated = String(ascii.prefix(11))
      guard !truncated.trimmingCharacters(in: .whitespaces).isEmpty else {
        throw TargetPartitioningError.invalidPlan("empty FAT32 volume label")
      }
      return truncated
    }

    static func isValidPartitionOrWholeDiskIdentifier(_ identifier: String) -> Bool {
      identifier.range(of: partitionOrWholeDiskPattern, options: .regularExpression) != nil
    }
  }

  /// Native Swift port of `omarchy_asahi.py`'s `preflight_stage` /
  /// `prepare_target` + `.28/osinstall.py`'s `partition_disk`, enforcing live
  /// bracketed `MinimumSizePreferred` + `MinimumSizeNoGuard` checks, container
  /// consistency, exact 1 MiB partition alignment, live stub revalidation, and
  /// mandatory removal-compatible pre-write receipt persistence before any
  /// image write.
  public struct NativeTargetPartitioner: Sendable {
    public static let partitionAlignmentBytes: UInt64 = 1024 * 1024
    private static let storePattern = #"\Adisk[0-9]+\z"#

    private let runner: any TargetPartitionCommandRunning

    public init(runner: any TargetPartitionCommandRunning) {
      self.runner = runner
    }

    /// Integer-safe `[95%, 105%]` stub partition size bounds without floating
    /// point precision loss or `UInt64(Double(...))` overflow.
    public static func stubSizeToleranceRange(
      for nominalStubSizeBytes: UInt64
    ) throws -> ClosedRange<UInt64> {
      guard nominalStubSizeBytes > 0 else {
        throw TargetPartitioningError.invalidPlan("stub size must be positive")
      }
      let q = nominalStubSizeBytes / 100
      let r = nominalStubSizeBytes % 100
      let lower = q * 95 + (r * 95) / 100
      let (qUpper, overflow1) = q.multipliedReportingOverflow(by: 105)
      let (upper, overflow2) = qUpper.addingReportingOverflow((r * 105) / 100)
      guard !overflow1, !overflow2, lower > 0, lower <= upper else {
        throw TargetPartitioningError.invalidPlan("stub size overflows tolerance calculation")
      }
      return lower...upper
    }

    /// Aligns `value` upward to `partitionAlignmentBytes` (1 MiB) with overflow
    /// protection (`OSInstaller.align` in `.28/osinstall.py:41-42`).
    public static func alignUpTo1MiB(_ value: UInt64) throws -> UInt64 {
      guard value > 0 else {
        throw TargetPartitioningError.invalidPlan("partition size must be positive")
      }
      let (added, overflow) = value.addingReportingOverflow(partitionAlignmentBytes - 1)
      guard !overflow else {
        throw TargetPartitioningError.invalidPlan("partition size overflows alignment")
      }
      return (added / partitionAlignmentBytes) * partitionAlignmentBytes
    }

    /// Computes exact 1 MiB-aligned OS partition allocations for `plan`,
    /// optionally sizing against `actualStubSizeBytes` (from the live created
    /// stub partition so a +5% actual stub never causes Root to overflow
    /// `plan.offsetBytes + plan.lengthBytes`).
    public static func computeOSPartitionAllocations(
      for plan: TargetPartitionPlan,
      actualStubSizeBytes: UInt64? = nil
    ) throws -> [PlannedOSPartitionAllocation] {
      try validatePlanBasics(plan)
      guard plan.osPartitions.count == 3,
        plan.osPartitions.map(\.role) == [.efi, .boot, .root]
      else {
        throw TargetPartitioningError.invalidPlan(
          "OS partition layout must contain EFI, Boot, and Root in order"
        )
      }
      let expandCount = plan.osPartitions.filter(\.expand).count
      guard expandCount <= 1 else {
        throw TargetPartitioningError.invalidPlan("at most one OS partition may expand")
      }

      var alignedSizes = [UInt64]()
      var minimumOSBytes: UInt64 = 0
      for spec in plan.osPartitions {
        let aligned = try alignUpTo1MiB(spec.sizeBytes)
        if let minimumImageBytes = spec.minimumImageBytes {
          guard minimumImageBytes > 0,
            minimumImageBytes % NativeRawPartitionWriter.blockAlignmentBytes == 0
          else {
            throw TargetPartitioningError.invalidPlan(
              "\(spec.name) minimumImageBytes must be a positive 4 KiB multiple"
            )
          }
          if !spec.expand {
            guard minimumImageBytes <= spec.sizeBytes else {
              throw TargetPartitioningError.invalidPlan(
                "\(spec.name) minimumImageBytes (\(minimumImageBytes) B) exceeds partition size (\(spec.sizeBytes) B)"
              )
            }
          }
        }
        let (sum, overflow) = minimumOSBytes.addingReportingOverflow(aligned)
        guard !overflow else {
          throw TargetPartitioningError.invalidPlan("OS partition sizes overflow")
        }
        minimumOSBytes = sum
        alignedSizes.append(aligned)
      }

      let effectiveStubBytes = actualStubSizeBytes ?? plan.stubSizeBytes
      let (minimumTotalBytes, totalOverflow) = effectiveStubBytes.addingReportingOverflow(
        minimumOSBytes
      )
      guard !totalOverflow else {
        throw TargetPartitioningError.invalidPlan("stub + OS sizes overflow")
      }
      guard plan.lengthBytes >= minimumTotalBytes else {
        throw TargetPartitioningError.approvedExtentTooSmall(
          available: plan.lengthBytes,
          required: minimumTotalBytes
        )
      }

      let osTotalBytes = plan.lengthBytes - effectiveStubBytes
      let expandBytes = osTotalBytes - minimumOSBytes

      return try zip(plan.osPartitions, alignedSizes).map { spec, aligned in
        let allocated: UInt64
        if spec.expand {
          let (expanded, overflow) = aligned.addingReportingOverflow(expandBytes)
          guard !overflow else {
            throw TargetPartitioningError.invalidPlan("expanded partition size overflow")
          }
          if let minimumImageBytes = spec.minimumImageBytes, minimumImageBytes > expanded {
            throw TargetPartitioningError.invalidPlan(
              "\(spec.name) minimumImageBytes (\(minimumImageBytes) B) exceeds expanded capacity (\(expanded) B)"
            )
          }
          allocated = expanded
        } else {
          allocated = aligned
        }
        let fatLabel: String?
        switch spec.format {
        case .fat32(let volumeID):
          if let volumeID, !TargetPartitionCommandBuilder.isValidFAT32VolumeID(volumeID) {
            throw TargetPartitioningError.invalidPlan("invalid FAT32 volume_id")
          }
          fatLabel = try TargetPartitionCommandBuilder.cleanedFAT32VolumeLabel(
            partitionName: spec.name,
            osName: plan.osName
          )
        case .none:
          fatLabel = nil
        }
        return PlannedOSPartitionAllocation(
          spec: spec,
          allocatedSizeBytes: allocated,
          fatVolumeLabel: fatLabel
        )
      }
    }

    /// Strictly read-only preflight before recording mutation intent
    /// (`AsahiStage1Adapter.preflight_stage`). Returns an immutable verified
    /// disk snapshot required by `prepareTarget`.
    public func preflight(
      plan: TargetPartitionPlan,
      prebootContext: PrebootMutationContext = .conservative
    ) throws -> TargetPartitionSnapshot {
      guard prebootContext.hasPrimaryOS else {
        throw TargetPartitioningError.primaryOSUnavailable
      }
      _ = try Self.computeOSPartitionAllocations(for: plan)
      let state = try runner.readLiveDiskState(storeIdentifier: plan.storeIdentifier)
      try verifyAllAPFSContainersConsistent(in: state)
      switch plan.candidateKind {
      case .resize(let sourceIdentifier, let minimumContainerBytes):
        _ = try verifyResizeCandidate(
          sourceIdentifier: sourceIdentifier,
          minimumContainerBytes: minimumContainerBytes,
          plan: plan,
          in: state
        )
      case .free:
        _ = try locateApprovedFreeExtent(plan: plan, in: state)
      }
      return TargetPartitionSnapshot(
        planDigest: plan.planDigest,
        state: state,
        verifiedByPreflight: true
      )
    }

    /// Runs the second bracketed check (requiring a verified `preflightSnapshot`
    /// BEFORE invoking `betweenChecks`), verifies zero geometry drift, re-checks
    /// live `MinimumSizePreferred` + `MinimumSizeNoGuard`, then executes
    /// `resizeContainer` (if `.resize`) and `addPartition` for the APFS stub.
    ///
    /// Every error after the first mutating command begins is wrapped in
    /// `.mutationFailedAfterStart(...)` so uncertain disk state never looks
    /// like a clean pre-mutation refusal.
    public func prepareTarget(
      plan: TargetPartitionPlan,
      preflightSnapshot: TargetPartitionSnapshot,
      prebootContext: PrebootMutationContext = .conservative,
      betweenChecks: (() throws -> Void)? = nil
    ) throws -> PreparedStubTarget {
      guard preflightSnapshot.verifiedByPreflight,
        preflightSnapshot.planDigest == plan.planDigest
      else {
        throw TargetPartitioningError.unverifiedPreflightSnapshot
      }
      guard prebootContext.hasPrimaryOS else {
        throw TargetPartitioningError.primaryOSUnavailable
      }
      _ = try Self.computeOSPartitionAllocations(for: plan)
      var mutationAttempted = false

      if let betweenChecks {
        do {
          try betweenChecks()
        } catch {
          let cleanAbort = evaluateCleanAbort(
            plan: plan,
            preflightSnapshot: preflightSnapshot,
            prebootContext: prebootContext,
            mutationAttempted: mutationAttempted
          )
          throw TargetPartitioningError.preMutationCheckFailed(
            stage: .betweenChecks,
            detail: String(describing: error),
            cleanAbort: cleanAbort
          )
        }
      }

      var state: LiveTargetDiskState
      do {
        state = try runner.readLiveDiskState(storeIdentifier: plan.storeIdentifier)
      } catch let error as TargetPartitioningError {
        throw error
      } catch {
        let cleanAbort = evaluateCleanAbort(
          plan: plan,
          preflightSnapshot: preflightSnapshot,
          prebootContext: prebootContext,
          mutationAttempted: mutationAttempted
        )
        throw TargetPartitioningError.preMutationCheckFailed(
          stage: .preflight,
          detail: String(describing: error),
          cleanAbort: cleanAbort
        )
      }
      let currentSnapshot = TargetPartitionSnapshot(
        planDigest: plan.planDigest,
        state: state,
        verifiedByPreflight: false
      )
      guard currentSnapshot.rows == preflightSnapshot.rows else {
        throw TargetPartitioningError.geometryDriftBeforeMutation
      }
      try verifyAllAPFSContainersConsistent(in: state)

      if case .resize(let sourceIdentifier, let minimumContainerBytes) = plan.candidateKind {
        let source: StoragePartition
        let newSize: UInt64
        do {
          (source, newSize) = try verifyResizeCandidate(
            sourceIdentifier: sourceIdentifier,
            minimumContainerBytes: minimumContainerBytes,
            plan: plan,
            in: state
          )
        } catch let error as TargetPartitioningError {
          throw error
        } catch {
          let cleanAbort = evaluateCleanAbort(
            plan: plan,
            preflightSnapshot: preflightSnapshot,
            prebootContext: prebootContext,
            mutationAttempted: mutationAttempted
          )
          throw TargetPartitioningError.preMutationCheckFailed(
            stage: .preflight,
            detail: String(describing: error),
            cleanAbort: cleanAbort
          )
        }
        mutationAttempted = true
        do {
          try runner.resizeAPFSContainer(
            partitionIdentifier: source.identifier,
            newSizeBytes: newSize
          )
          state = try runner.readLiveDiskState(storeIdentifier: plan.storeIdentifier)
        } catch {
          throw TargetPartitioningError.mutationFailedAfterStart(
            stage: .resizeContainer(partitionIdentifier: source.identifier, newSizeBytes: newSize),
            detail: String(describing: error),
            createdPartitionsSoFar: []
          )
        }
      }

      let freeExtent: (afterIdentifier: String, offsetBytes: UInt64, sizeBytes: UInt64)
      do {
        freeExtent = try locateApprovedFreeExtent(plan: plan, in: state)
      } catch let error as TargetPartitioningError {
        if mutationAttempted {
          throw TargetPartitioningError.mutationFailedAfterStart(
            stage: .addStubPartition(afterIdentifier: "", sizeBytes: plan.stubSizeBytes),
            detail: String(describing: error),
            createdPartitionsSoFar: []
          )
        }
        throw error
      }

      mutationAttempted = true
      do {
        try runner.addPartition(
          afterIdentifier: freeExtent.afterIdentifier,
          filesystem: "apfs",
          label: plan.osName,
          sizeBytes: plan.stubSizeBytes
        )
      } catch {
        throw TargetPartitioningError.mutationFailedAfterStart(
          stage: .addStubPartition(
            afterIdentifier: freeExtent.afterIdentifier,
            sizeBytes: plan.stubSizeBytes
          ),
          detail: String(describing: error),
          createdPartitionsSoFar: []
        )
      }

      do {
        let afterStubState = try runner.readLiveDiskState(storeIdentifier: plan.storeIdentifier)
        let stubPartition = try locateAndVerifyCreatedStub(
          afterIdentifier: freeExtent.afterIdentifier,
          plan: plan,
          in: afterStubState
        )
        let evidence = try Self.encodeTargetEvidence(
          planDigest: plan.planDigest,
          stub: stubPartition
        )
        return PreparedStubTarget(
          planDigest: plan.planDigest,
          partition: stubPartition,
          targetEvidenceJSON: evidence
        )
      } catch {
        throw TargetPartitioningError.mutationFailedAfterStart(
          stage: .verifyCreatedStub,
          detail: String(describing: error),
          createdPartitionsSoFar: []
        )
      }
    }

    /// Revalidates `preparedStub` against live disk state, creates EFI
    /// (`EFI - Omarc` FAT32), Linux Boot, and Linux Root partitions sized to
    /// the actual remaining extent after the live stub, and atomically writes
    /// + `fsync`s the mandatory removal-compatible `.partitions.receipt` (and
    /// optional extended receipt) BEFORE any image population may begin.
    public func createOSPartitionsAndRecordReceipt(
      plan: TargetPartitionPlan,
      preparedStub: PreparedStubTarget,
      removalPartitionsReceiptURL: URL,
      extendedReceiptURL: URL? = nil
    ) throws -> PartitionedTargetLayout {
      guard preparedStub.planDigest == plan.planDigest,
        preparedStub.partition.offsetBytes == plan.offsetBytes,
        let expectedStubUUID = NativeRawPartitionWriter.canonicalUUID(
          preparedStub.partition.uuid,
          uppercase: true
        )
      else {
        throw TargetPartitioningError.preparedStubVerificationFailed(
          "prepared stub does not match approved plan"
        )
      }
      if let extendedReceiptURL,
        Self.urlsMayAlias(removalPartitionsReceiptURL, extendedReceiptURL)
      {
        throw TargetPartitioningError.invalidPlan(
          "extendedReceiptURL must not alias removalPartitionsReceiptURL"
        )
      }

      // Re-verify live stub partition UUID, type, offset, and size before creating OS partitions.
      let liveBeforeOS = try runner.readLiveDiskState(storeIdentifier: plan.storeIdentifier)
      let tolerance = try Self.stubSizeToleranceRange(for: plan.stubSizeBytes)
      let matchingStubs = liveBeforeOS.partitions.filter {
        $0.identifier == preparedStub.partition.identifier
          && NativeRawPartitionWriter.canonicalUUID($0.uuid, uppercase: true) == expectedStubUUID
      }
      guard matchingStubs.count == 1,
        let liveStub = matchingStubs.first,
        liveStub.contentType == "Apple_APFS",
        liveStub.offsetBytes == plan.offsetBytes,
        liveStub.sizeBytes == preparedStub.partition.sizeBytes,
        tolerance.contains(liveStub.sizeBytes)
      else {
        throw TargetPartitioningError.preparedStubVerificationFailed(
          "live APFS stub partition does not match prepared target"
        )
      }

      // Validate baseline plan and compute aligned minimum sizes for each OS partition.
      let baseAllocations = try Self.computeOSPartitionAllocations(
        for: plan,
        actualStubSizeBytes: liveStub.sizeBytes
      )
      let minimumAlignedSizes = try baseAllocations.map {
        try Self.alignUpTo1MiB($0.spec.sizeBytes)
      }
      let (planEnd, planEndOverflow) = plan.offsetBytes.addingReportingOverflow(plan.lengthBytes)
      guard !planEndOverflow else {
        throw TargetPartitioningError.invalidPlan("plan extent overflows")
      }

      var created = [StoragePartition]()
      var seenUUIDs: Set<String> = [expectedStubUUID]
      var previousPartition = liveStub

      for (index, baseAllocation) in baseAllocations.enumerated() {
        let spec = baseAllocation.spec
        let filesystem = "%\(spec.partitionType)%"
        let minimumThis = minimumAlignedSizes[index]
        let minimumTrailing = minimumAlignedSizes[(index + 1)...].reduce(UInt64(0), +)

        // Recompute remaining capacity from verified live previousEnd before each
        // partition creation so an accepted <= 1 MiB gap or oversize on EFI/Boot
        // never pushes Root past planEnd.
        let effectiveAllocation: PlannedOSPartitionAllocation
        do {
          guard previousPartition.endBytes <= planEnd else {
            throw TargetPartitioningError.approvedExtentTooSmall(
              available: 0,
              required: minimumThis + minimumTrailing
            )
          }
          let remainingBytes = planEnd - previousPartition.endBytes
          guard remainingBytes >= minimumThis + minimumTrailing else {
            throw TargetPartitioningError.approvedExtentTooSmall(
              available: remainingBytes,
              required: minimumThis + minimumTrailing
            )
          }
          let requestedSize: UInt64
          if spec.expand {
            let rawAvailable = remainingBytes - minimumTrailing
            let alignedDown =
              (rawAvailable / NativeRawPartitionWriter.blockAlignmentBytes)
              * NativeRawPartitionWriter.blockAlignmentBytes
            guard alignedDown >= minimumThis,
              alignedDown >= (spec.minimumImageBytes ?? 0),
              previousPartition.endBytes.addingReportingOverflow(alignedDown).overflow == false,
              previousPartition.endBytes + alignedDown <= planEnd
            else {
              throw TargetPartitioningError.approvedExtentTooSmall(
                available: alignedDown,
                required: max(minimumThis, spec.minimumImageBytes ?? 0)
              )
            }
            requestedSize = alignedDown
          } else {
            requestedSize = minimumThis
          }
          effectiveAllocation = PlannedOSPartitionAllocation(
            spec: spec,
            allocatedSizeBytes: requestedSize,
            fatVolumeLabel: baseAllocation.fatVolumeLabel
          )
        } catch {
          throw TargetPartitioningError.mutationFailedAfterStart(
            stage: .addOSPartition(
              name: spec.name,
              afterIdentifier: previousPartition.identifier,
              sizeBytes: minimumThis
            ),
            detail: String(describing: error),
            createdPartitionsSoFar: [liveStub] + created
          )
        }

        let newPartition: StoragePartition
        do {
          try runner.addPartition(
            afterIdentifier: previousPartition.identifier,
            filesystem: filesystem,
            label: "%noformat%",
            sizeBytes: effectiveAllocation.allocatedSizeBytes
          )
          let state = try runner.readLiveDiskState(storeIdentifier: plan.storeIdentifier)
          newPartition = try locateAndVerifyCreatedOSPartition(
            allocation: effectiveAllocation,
            after: previousPartition,
            planEndBytes: planEnd,
            seenUUIDs: seenUUIDs,
            in: state
          )
        } catch {
          throw TargetPartitioningError.mutationFailedAfterStart(
            stage: .addOSPartition(
              name: spec.name,
              afterIdentifier: previousPartition.identifier,
              sizeBytes: effectiveAllocation.allocatedSizeBytes
            ),
            detail: String(describing: error),
            createdPartitionsSoFar: [liveStub] + created
          )
        }

        if let uuid = NativeRawPartitionWriter.canonicalUUID(newPartition.uuid, uppercase: true) {
          seenUUIDs.insert(uuid)
        }
        created.append(newPartition)

        if case .fat32(let volumeID) = spec.format {
          guard let label = effectiveAllocation.fatVolumeLabel else {
            throw TargetPartitioningError.mutationFailedAfterStart(
              stage: .formatFAT32(partitionIdentifier: newPartition.identifier, volumeLabel: ""),
              detail: "missing FAT32 volume label",
              createdPartitionsSoFar: [liveStub] + created
            )
          }
          do {
            try runner.formatFAT32(
              partitionIdentifier: newPartition.identifier,
              volumeLabel: label,
              volumeID: volumeID
            )
          } catch {
            throw TargetPartitioningError.mutationFailedAfterStart(
              stage: .formatFAT32(
                partitionIdentifier: newPartition.identifier,
                volumeLabel: label
              ),
              detail: String(describing: error),
              createdPartitionsSoFar: [liveStub] + created
            )
          }
        }

        previousPartition = newPartition
      }

      guard created.count == 3 else {
        throw TargetPartitioningError.mutationFailedAfterStart(
          stage: .recordPreWriteReceipt,
          detail: "expected 3 OS partitions",
          createdPartitionsSoFar: [liveStub] + created
        )
      }
      let efi = created[0]
      let boot = created[1]
      let root = created[2]

      let records: [PreWritePartitionRecord] = [
        PreWritePartitionRecord(
          role: .stub,
          partitionIdentifier: liveStub.identifier,
          uuid: liveStub.uuid,
          offsetBytes: liveStub.offsetBytes,
          sizeBytes: liveStub.sizeBytes
        ),
        PreWritePartitionRecord(
          role: .efi,
          partitionIdentifier: efi.identifier,
          uuid: efi.uuid,
          offsetBytes: efi.offsetBytes,
          sizeBytes: efi.sizeBytes,
          expectedSHA256: baseAllocations[0].spec.expectedImageSHA256
        ),
        PreWritePartitionRecord(
          role: .boot,
          partitionIdentifier: boot.identifier,
          uuid: boot.uuid,
          offsetBytes: boot.offsetBytes,
          sizeBytes: boot.sizeBytes,
          expectedSHA256: baseAllocations[1].spec.expectedImageSHA256
        ),
        PreWritePartitionRecord(
          role: .root,
          partitionIdentifier: root.identifier,
          uuid: root.uuid,
          offsetBytes: root.offsetBytes,
          sizeBytes: root.sizeBytes,
          expectedSHA256: baseAllocations[2].spec.expectedImageSHA256
        ),
      ]
      let receipt = PreWritePartitionReceipt(
        planDigest: plan.planDigest,
        partitions: records
      )
      do {
        try receipt.validate(planOffset: plan.offsetBytes, planLength: plan.lengthBytes)
        // Mandatory removal-compatible .partitions.receipt written BEFORE any image write.
        try receipt.writeAtomically(to: removalPartitionsReceiptURL)
        if let extendedReceiptURL {
          try receipt.writeExtendedAtomically(to: extendedReceiptURL)
        }
      } catch {
        throw TargetPartitioningError.mutationFailedAfterStart(
          stage: .recordPreWriteReceipt,
          detail: String(describing: error),
          createdPartitionsSoFar: [liveStub] + created
        )
      }

      return PartitionedTargetLayout(
        stub: liveStub,
        efi: efi,
        boot: boot,
        root: root,
        receipt: receipt
      )
    }

    // MARK: - Validation Helpers

    private static func validatePlanBasics(_ plan: TargetPartitionPlan) throws {
      guard SHA256Digest(hexadecimal: plan.planDigest) != nil else {
        throw TargetPartitioningError.invalidPlan("invalid plan_digest")
      }
      guard plan.storeIdentifier.range(of: storePattern, options: .regularExpression) != nil else {
        throw TargetPartitioningError.invalidPlan("invalid store identifier")
      }
      guard plan.lengthBytes > 0,
        plan.stubSizeBytes > 0,
        plan.offsetBytes.addingReportingOverflow(plan.lengthBytes).overflow == false
      else {
        throw TargetPartitioningError.invalidPlan("invalid target extent or stub size")
      }
      _ = try stubSizeToleranceRange(for: plan.stubSizeBytes)
      guard !plan.osName.isEmpty, plan.osName.count <= 80, !plan.osName.contains("/") else {
        throw TargetPartitioningError.invalidPlan("invalid OS name")
      }
      if case .resize(let sourceIdentifier, let minimumContainerBytes) = plan.candidateKind {
        guard NativeRawPartitionWriter.isValidPartitionIdentifier(sourceIdentifier),
          sourceIdentifier.hasPrefix(plan.storeIdentifier + "s"),
          minimumContainerBytes > 0
        else {
          throw TargetPartitioningError.invalidPlan("invalid resize source candidate")
        }
      } else if case .free(let afterIdentifier) = plan.candidateKind {
        guard TargetPartitionCommandBuilder.isValidPartitionOrWholeDiskIdentifier(afterIdentifier),
          afterIdentifier == plan.storeIdentifier
            || afterIdentifier.hasPrefix(plan.storeIdentifier + "s")
        else {
          throw TargetPartitioningError.invalidPlan("invalid free-space predecessor identifier")
        }
      }
    }

    private func verifyAllAPFSContainersConsistent(in state: LiveTargetDiskState) throws {
      for partition in state.partitions where partition.contentType == "Apple_APFS" {
        try verifyContainerCapacity(for: partition, in: state)
      }
    }

    private func verifyContainerCapacity(
      for partition: StoragePartition,
      in state: LiveTargetDiskState
    ) throws {
      guard let container = state.container(forPhysicalStore: partition.identifier) else {
        throw TargetPartitioningError.missingAPFSContainer(
          partitionIdentifier: partition.identifier
        )
      }
      guard NativeRawPartitionWriter.canonicalUUID(container.containerUUID, uppercase: true) != nil
      else {
        throw TargetPartitioningError.invalidAPFSContainerUUID(
          partitionIdentifier: partition.identifier
        )
      }
      guard container.capacityCeilingBytes == partition.sizeBytes else {
        throw TargetPartitioningError.trappedAPFSContainer(
          partitionIdentifier: partition.identifier,
          ceilingBytes: container.capacityCeilingBytes,
          partitionSizeBytes: partition.sizeBytes
        )
      }
    }

    private func verifyResizeCandidate(
      sourceIdentifier: String,
      minimumContainerBytes: UInt64,
      plan: TargetPartitionPlan,
      in state: LiveTargetDiskState
    ) throws -> (source: StoragePartition, newSizeBytes: UInt64) {
      let matches = state.partitions.filter { $0.identifier == sourceIdentifier }
      guard matches.count == 1, let source = matches.first else {
        throw TargetPartitioningError.sourcePartitionMissingOrAmbiguous(
          identifier: sourceIdentifier
        )
      }
      try verifyContainerCapacity(for: source, in: state)
      let (sourceEnd, overflow) = source.offsetBytes.addingReportingOverflow(source.sizeBytes)
      guard !overflow, source.sizeBytes >= plan.lengthBytes else {
        throw TargetPartitioningError.approvedSourceGeometryChanged(
          sourceIdentifier: source.identifier,
          expectedOffset: plan.offsetBytes,
          actualOffset: source.offsetBytes
        )
      }
      let derivedOffset = sourceEnd - plan.lengthBytes
      guard derivedOffset == plan.offsetBytes else {
        throw TargetPartitioningError.approvedSourceGeometryChanged(
          sourceIdentifier: source.identifier,
          expectedOffset: plan.offsetBytes,
          actualOffset: derivedOffset
        )
      }
      let newSize = source.sizeBytes - plan.lengthBytes
      guard newSize >= minimumContainerBytes else {
        throw TargetPartitioningError.resizeWouldCrossPlanMinimum(
          requestedBytes: newSize,
          planMinimumBytes: minimumContainerBytes
        )
      }
      try verifyLiveResizeLimits(for: source, requestedNewSizeBytes: newSize)
      return (source, newSize)
    }

    private func verifyLiveResizeLimits(
      for source: StoragePartition,
      requestedNewSizeBytes: UInt64
    ) throws {
      let limits = try runner.readResizeLimits(partitionIdentifier: source.identifier)
      if let currentSize = limits.currentSizeBytes, currentSize != source.sizeBytes {
        throw TargetPartitioningError.resizeContainerSizeDrift(
          partitionIdentifier: source.identifier,
          expectedSizeBytes: source.sizeBytes,
          reportedSizeBytes: currentSize
        )
      }
      if let containerCurrent = limits.containerCurrentSizeBytes,
        containerCurrent != source.sizeBytes
      {
        throw TargetPartitioningError.resizeContainerSizeDrift(
          partitionIdentifier: source.identifier,
          expectedSizeBytes: source.sizeBytes,
          reportedSizeBytes: containerCurrent
        )
      }
      guard limits.minimumPreferredSizeBytes > 0,
        limits.minimumPreferredSizeBytes <= source.sizeBytes
      else {
        throw TargetPartitioningError.resizeLimitsUnavailable(
          partitionIdentifier: source.identifier
        )
      }
      if let noGuard = limits.minimumNoGuardSizeBytes {
        guard noGuard > 0, noGuard <= source.sizeBytes else {
          throw TargetPartitioningError.resizeLimitsUnavailable(
            partitionIdentifier: source.identifier
          )
        }
      }
      let effectiveMinimum = limits.effectiveMinimumSizeBytes
      guard requestedNewSizeBytes >= effectiveMinimum else {
        throw TargetPartitioningError.resizeWouldCrossLiveMinimum(
          requestedBytes: requestedNewSizeBytes,
          minimumPreferredBytes: limits.minimumPreferredSizeBytes,
          minimumNoGuardBytes: limits.minimumNoGuardSizeBytes
        )
      }
    }

    private func locateApprovedFreeExtent(
      plan: TargetPartitionPlan,
      in state: LiveTargetDiskState
    ) throws -> (afterIdentifier: String, offsetBytes: UInt64, sizeBytes: UInt64) {
      let requiredPredecessor: String?
      switch plan.candidateKind {
      case .free(let afterIdentifier):
        requiredPredecessor = afterIdentifier
      case .resize(let sourceIdentifier, _):
        requiredPredecessor = sourceIdentifier
      }
      let matches = state.diskSegments.compactMap {
        segment -> (afterIdentifier: String, offsetBytes: UInt64, sizeBytes: UInt64)? in
        guard case .freeSpace(let after, let offset, let size) = segment,
          offset == plan.offsetBytes,
          size >= plan.lengthBytes,
          requiredPredecessor == nil || after == requiredPredecessor
        else {
          return nil
        }
        return (after, offset, size)
      }
      guard matches.count == 1, let match = matches.first else {
        throw TargetPartitioningError.freeExtentMissingOrAmbiguous(
          offsetBytes: plan.offsetBytes,
          requiredLengthBytes: plan.lengthBytes
        )
      }
      return match
    }

    private func locateAndVerifyCreatedStub(
      afterIdentifier: String,
      plan: TargetPartitionPlan,
      in state: LiveTargetDiskState
    ) throws -> StoragePartition {
      let candidate: StoragePartition?
      if afterIdentifier == plan.storeIdentifier {
        candidate = state.partitions.first
      } else if let prevIndex = state.partitions.firstIndex(where: {
        $0.identifier == afterIdentifier
      }),
        prevIndex + 1 < state.partitions.count
      {
        candidate = state.partitions[prevIndex + 1]
      } else {
        candidate = nil
      }
      let tolerance = try Self.stubSizeToleranceRange(for: plan.stubSizeBytes)
      guard let stub = candidate,
        stub.identifier != afterIdentifier,
        NativeRawPartitionWriter.isValidPartitionIdentifier(stub.identifier),
        stub.contentType == "Apple_APFS",
        stub.offsetBytes == plan.offsetBytes,
        tolerance.contains(stub.sizeBytes),
        NativeRawPartitionWriter.canonicalUUID(stub.uuid, uppercase: true) != nil
      else {
        throw TargetPartitioningError.preparedStubVerificationFailed(
          "prepared APFS target partition did not match the approved plan"
        )
      }
      return stub
    }

    private func locateAndVerifyCreatedOSPartition(
      allocation: PlannedOSPartitionAllocation,
      after previous: StoragePartition,
      planEndBytes: UInt64,
      seenUUIDs: Set<String>,
      in state: LiveTargetDiskState
    ) throws -> StoragePartition {
      let spec = allocation.spec
      guard
        let prevIndex = state.partitions.firstIndex(where: { $0.identifier == previous.identifier }
        ),
        prevIndex + 1 < state.partitions.count
      else {
        throw TargetPartitioningError.createdPartitionVerificationFailed(
          name: spec.name,
          reason: "newly created partition not found after \(previous.identifier)"
        )
      }
      let created = state.partitions[prevIndex + 1]
      guard NativeRawPartitionWriter.isValidPartitionIdentifier(created.identifier),
        created.identifier != previous.identifier,
        spec.expectedContentTypes.contains(created.contentType),
        let uuid = NativeRawPartitionWriter.canonicalUUID(created.uuid, uppercase: true),
        !seenUUIDs.contains(uuid),
        created.sizeBytes > 0,
        created.offsetBytes >= previous.endBytes,
        created.offsetBytes - previous.endBytes <= Self.partitionAlignmentBytes,
        created.offsetBytes.addingReportingOverflow(created.sizeBytes).overflow == false,
        created.endBytes <= planEndBytes
      else {
        throw TargetPartitioningError.createdPartitionVerificationFailed(
          name: spec.name,
          reason: "created partition geometry, gap, UUID, or type violated the approved plan"
        )
      }
      // Enforce created partition size matches requested allocation within 1 MiB alignment slack.
      let sizeDelta =
        created.sizeBytes >= allocation.allocatedSizeBytes
        ? created.sizeBytes - allocation.allocatedSizeBytes
        : allocation.allocatedSizeBytes - created.sizeBytes
      guard sizeDelta <= Self.partitionAlignmentBytes else {
        throw TargetPartitioningError.createdPartitionVerificationFailed(
          name: spec.name,
          reason:
            "created partition size (\(created.sizeBytes) B) drifted from requested (\(allocation.allocatedSizeBytes) B)"
        )
      }
      // Enforce expandable Root NEVER falls below its configured minimum size
      // even within the +/- 1 MiB GPT alignment tolerance.
      if spec.expand, created.sizeBytes < spec.sizeBytes {
        throw TargetPartitioningError.createdPartitionVerificationFailed(
          name: spec.name,
          reason:
            "created expandable partition (\(created.sizeBytes) B) is smaller than configured minimum (\(spec.sizeBytes) B)"
        )
      }
      if let minimumImageBytes = spec.minimumImageBytes, created.sizeBytes < minimumImageBytes {
        throw TargetPartitioningError.createdPartitionVerificationFailed(
          name: spec.name,
          reason:
            "created partition (\(created.sizeBytes) B) is smaller than image (\(minimumImageBytes) B)"
        )
      }
      return created
    }

    private static func urlsMayAlias(_ lhs: URL, _ rhs: URL) -> Bool {
      let leftStd = lhs.standardizedFileURL
      let rightStd = rhs.standardizedFileURL
      if leftStd.path.lowercased() == rightStd.path.lowercased() {
        return true
      }
      let leftParent = leftStd.deletingLastPathComponent().resolvingSymlinksInPath()
      let rightParent = rightStd.deletingLastPathComponent().resolvingSymlinksInPath()
      let leftCanonical = leftParent.appendingPathComponent(leftStd.lastPathComponent).path
      let rightCanonical = rightParent.appendingPathComponent(rightStd.lastPathComponent).path
      if leftCanonical.lowercased() == rightCanonical.lowercased() {
        return true
      }
      var leftStat = stat()
      var rightStat = stat()
      if lstat(leftStd.path, &leftStat) == 0, lstat(rightStd.path, &rightStat) == 0,
        leftStat.st_dev == rightStat.st_dev, leftStat.st_ino == rightStat.st_ino
      {
        return true
      }
      return false
    }

    /// Evaluates whether a failure thrown by `prepareTarget` qualifies for a
    /// clean 4→3 rollback of an uncommitted `apfs_preparation_started` event
    /// written by the current invocation (`omarchy_asahi.py:2115-2126,
    /// 2191-2196, 2230-2245`).
    ///
    /// Explicitly excludes geometry conflicts (`.geometryDriftBeforeMutation`,
    /// `.resizeContainerSizeDrift`, `.approvedSourceGeometryChanged`,
    /// `.trappedAPFSContainer`, `.freeExtentMissingOrAmbiguous`,
    /// `.sourcePartitionMissingOrAmbiguous`) and all post-start mutation errors.
    public func isCleanPreMutationAbort(
      for error: TargetPartitioningError,
      plan: TargetPartitionPlan,
      preflightSnapshot: TargetPartitionSnapshot,
      prebootContext: PrebootMutationContext
    ) -> Bool {
      let eligibleError: Bool
      switch error {
      case .preMutationCheckFailed(_, _, let cleanAbort):
        eligibleError = cleanAbort
      case .resizeWouldCrossLiveMinimum, .resizeWouldCrossPlanMinimum, .resizeLimitsUnavailable:
        eligibleError = true
      default:
        eligibleError = false
      }
      guard eligibleError else {
        return false
      }
      return evaluateCleanAbort(
        plan: plan,
        preflightSnapshot: preflightSnapshot,
        prebootContext: prebootContext,
        mutationAttempted: false
      )
    }

    private func evaluateCleanAbort(
      plan: TargetPartitionPlan,
      preflightSnapshot: TargetPartitionSnapshot,
      prebootContext: PrebootMutationContext,
      mutationAttempted: Bool
    ) -> Bool {
      guard !prebootContext.mayMutatePreboot,
        !mutationAttempted,
        preflightSnapshot.verifiedByPreflight,
        preflightSnapshot.planDigest == plan.planDigest
      else {
        return false
      }
      guard let current = try? runner.readLiveDiskState(storeIdentifier: plan.storeIdentifier)
      else {
        return false
      }
      do {
        try verifyAllAPFSContainersConsistent(in: current)
      } catch {
        return false
      }
      return TargetPartitionSnapshot(
        planDigest: plan.planDigest,
        state: current,
        verifiedByPreflight: false
      ).rows == preflightSnapshot.rows
    }

    static func encodeTargetEvidence(planDigest: String, stub: StoragePartition) throws -> Data {
      struct TargetEvidence: Encodable {
        let planDigest: String
        let partitionIdentifier: String
        let offsetBytes: UInt64
        let sizeBytes: UInt64
        let uuid: String

        enum CodingKeys: String, CodingKey {
          case planDigest = "plan_digest"
          case partitionIdentifier = "partition_identifier"
          case offsetBytes = "offset_bytes"
          case sizeBytes = "size_bytes"
          case uuid
        }
      }
      let evidence = TargetEvidence(
        planDigest: planDigest,
        partitionIdentifier: stub.identifier,
        offsetBytes: stub.offsetBytes,
        sizeBytes: stub.sizeBytes,
        uuid: stub.uuid
      )
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
      return try encoder.encode(evidence)
    }
  }
#endif
