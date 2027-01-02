#if os(macOS)
  import CoreFoundation
  import Darwin
  import Foundation

  /// Read-only APFS container resize limits reported by
  /// `diskutil apfs resizeContainer <container> limits -plist`.
  ///
  /// Preserves both `MinimumSizePreferred` (used for planning and admission)
  /// and `MinimumSizeNoGuard` (used for live pre-mutation diagnostics).
  public struct APFSResizeLimits: Equatable, Sendable {
    public let minimumPreferredSizeBytes: UInt64
    public let minimumNoGuardSizeBytes: UInt64?
    public let currentSizeBytes: UInt64?
    public let containerCurrentSizeBytes: UInt64?
    public let maximumSizeBytes: UInt64?

    public init(
      minimumPreferredSizeBytes: UInt64,
      minimumNoGuardSizeBytes: UInt64? = nil,
      currentSizeBytes: UInt64? = nil,
      containerCurrentSizeBytes: UInt64? = nil,
      maximumSizeBytes: UInt64? = nil
    ) {
      self.minimumPreferredSizeBytes = minimumPreferredSizeBytes
      self.minimumNoGuardSizeBytes = minimumNoGuardSizeBytes
      self.currentSizeBytes = currentSizeBytes
      self.containerCurrentSizeBytes = containerCurrentSizeBytes
      self.maximumSizeBytes = maximumSizeBytes
    }

    /// Execution-safe minimum matching `omarchy_asahi.py:1885-1899`
    /// (`max(MinimumSizePreferred, MinimumSizeNoGuard)` when both are present).
    public var effectiveMinimumSizeBytes: UInt64 {
      max(minimumPreferredSizeBytes, minimumNoGuardSizeBytes ?? 0)
    }
  }

  /// One GPT partition on the target physical disk.
  public struct StoragePartition: Equatable, Sendable {
    public let identifier: String
    public let uuid: String
    public let contentType: String
    public let offsetBytes: UInt64
    public let sizeBytes: UInt64
    public let volumeName: String

    public init(
      identifier: String,
      uuid: String,
      contentType: String,
      offsetBytes: UInt64,
      sizeBytes: UInt64,
      volumeName: String = ""
    ) {
      self.identifier = identifier
      self.uuid = uuid
      self.contentType = contentType
      self.offsetBytes = offsetBytes
      self.sizeBytes = sizeBytes
      self.volumeName = volumeName
    }

    public var endBytes: UInt64 {
      offsetBytes + sizeBytes
    }
  }

  /// Ordered GPT segments including synthesized unallocated gaps larger than
  /// upstream `DiskUtil.FREE_THRESHOLD` (16 MiB).
  public enum StorageDiskSegment: Equatable, Sendable {
    case partition(StoragePartition)
    case freeSpace(afterIdentifier: String, offsetBytes: UInt64, sizeBytes: UInt64)

    public var offsetBytes: UInt64 {
      switch self {
      case .partition(let partition):
        partition.offsetBytes
      case .freeSpace(_, let offsetBytes, _):
        offsetBytes
      }
    }

    public var sizeBytes: UInt64 {
      switch self {
      case .partition(let partition):
        partition.sizeBytes
      case .freeSpace(_, _, let sizeBytes):
        sizeBytes
      }
    }

    public var endBytes: UInt64 {
      offsetBytes + sizeBytes
    }

    public var isFreeSpace: Bool {
      if case .freeSpace = self { true } else { false }
    }
  }

  /// One APFS volume inside a container.
  public struct StorageAPFSVolume: Equatable, Sendable {
    public let identifier: String
    public let uuid: String
    public let name: String
    public let roles: [String]
    public let capacityInUseBytes: UInt64?
    public let mountPoint: String?
    public let volumeGroupUUID: String?

    public init(
      identifier: String,
      uuid: String,
      name: String,
      roles: [String],
      capacityInUseBytes: UInt64? = nil,
      mountPoint: String? = nil,
      volumeGroupUUID: String? = nil
    ) {
      self.identifier = identifier
      self.uuid = uuid
      self.name = name
      self.roles = roles.sorted()
      self.capacityInUseBytes = capacityInUseBytes
      self.mountPoint = mountPoint
      self.volumeGroupUUID = volumeGroupUUID
    }
  }

  /// One APFS volume group linking a System and Data volume.
  public struct StorageAPFSVolumeGroup: Equatable, Sendable {
    public let uuid: String
    public let systemVolumeIdentifier: String?
    public let dataVolumeIdentifier: String?

    public init(
      uuid: String,
      systemVolumeIdentifier: String?,
      dataVolumeIdentifier: String?
    ) {
      self.uuid = uuid
      self.systemVolumeIdentifier = systemVolumeIdentifier
      self.dataVolumeIdentifier = dataVolumeIdentifier
    }
  }

  /// Whether an APFS OS installation's `/Library` and `SystemVersion*.plist`
  /// were directly observed (mounted/booted), left uninspected because the
  /// System volume was unmounted, or unreadable due to `EACCES`/`EPERM`.
  public enum StorageAPFSOSInspectionState: Equatable, Sendable {
    case verifiedMounted
    case unmountedUnverified
    case unreadablePermissionDenied
  }

  /// One OS or macOS stub discovered inside an APFS container.
  public struct StorageAPFSOSInstallation: Equatable, Sendable {
    public let volumeGroupUUID: String
    public let label: String
    public let isStub: Bool
    public let version: String?
    public let systemVolumeIdentifier: String
    public let dataVolumeIdentifier: String
    public let inspectionState: StorageAPFSOSInspectionState

    public init(
      volumeGroupUUID: String,
      label: String,
      isStub: Bool,
      version: String?,
      systemVolumeIdentifier: String,
      dataVolumeIdentifier: String,
      inspectionState: StorageAPFSOSInspectionState = .verifiedMounted
    ) {
      self.volumeGroupUUID = volumeGroupUUID
      self.label = label
      self.isStub = isStub
      self.version = version
      self.systemVolumeIdentifier = systemVolumeIdentifier
      self.dataVolumeIdentifier = dataVolumeIdentifier
      self.inspectionState = inspectionState
    }

    public var isVerifiedStub: Bool {
      inspectionState == .verifiedMounted && isStub
    }

    public var isUnmountedUnverified: Bool {
      inspectionState == .unmountedUnverified
    }

    public var isUnreadablePermissionDenied: Bool {
      inspectionState == .unreadablePermissionDenied
    }
  }

  /// One single-store APFS container backed by a partition on the target disk.
  public struct StorageAPFSContainer: Equatable, Sendable {
    public let containerReference: String
    public let containerUUID: String
    public let physicalStoreIdentifier: String
    public let physicalStoreUUID: String
    public let capacityCeilingBytes: UInt64
    public let capacityFreeBytes: UInt64
    public let volumes: [StorageAPFSVolume]
    public let volumeGroups: [StorageAPFSVolumeGroup]
    public let osInstallations: [StorageAPFSOSInstallation]
    public let resizeLimits: APFSResizeLimits?

    public init(
      containerReference: String,
      containerUUID: String,
      physicalStoreIdentifier: String,
      physicalStoreUUID: String,
      capacityCeilingBytes: UInt64,
      capacityFreeBytes: UInt64,
      volumes: [StorageAPFSVolume],
      volumeGroups: [StorageAPFSVolumeGroup] = [],
      osInstallations: [StorageAPFSOSInstallation] = [],
      resizeLimits: APFSResizeLimits? = nil
    ) {
      self.containerReference = containerReference
      self.containerUUID = containerUUID
      self.physicalStoreIdentifier = physicalStoreIdentifier
      self.physicalStoreUUID = physicalStoreUUID
      self.capacityCeilingBytes = capacityCeilingBytes
      self.capacityFreeBytes = capacityFreeBytes
      self.volumes = volumes
      self.volumeGroups = volumeGroups
      self.osInstallations = osInstallations
      self.resizeLimits = resizeLimits
    }
  }

  /// One complete 4-partition Omarchy installation recognized for install
  /// planning (`replace` candidate parity with `omarchy_planner.py`).
  public struct RecognizedExistingInstall: Equatable, Sendable {
    public let stubPartition: StoragePartition
    public let espPartition: StoragePartition
    public let bootPartition: StoragePartition
    public let rootPartition: StoragePartition
    public let volumeGroupUUID: String
    public let label: String
    public let absorbedStartOffsetBytes: UInt64
    public let absorbedEndOffsetBytes: UInt64

    public var members: [StoragePartition] {
      [stubPartition, espPartition, bootPartition, rootPartition]
    }
  }

  /// Install-time recognition view derived from `StorageTopology`.
  ///
  /// Distinct from `RemovalLayout.recognize(...)`: install planning recognizes
  /// complete 4-partition installs for `replace` candidates and surfaces
  /// trapped containers, bare stubs, or partial remnants without assuming
  /// removal's stricter proof and journal policies.
  public enum StorageInstallRecognition: Equatable, Sendable {
    case clean
    case trappedContainer(trappedBytes: UInt64, topology: MacOSTrappedTopology)
    case completeInstalls([RecognizedExistingInstall])
    case bareStub(partition: StoragePartition, volumeName: String)
    case partialInstall(partitions: [StoragePartition])
  }

  /// Unified read-only snapshot of the internal disk, GPT partitions, APFS
  /// containers, resize limits, and optional snapshot constraints captured in a
  /// single probe pass.
  public struct StorageTopology: Equatable, Sendable {
    public static let freeSpaceThresholdBytes: UInt64 = 16 * 1024 * 1024
    public static let gptHeaderReserveBytes: UInt64 = 40 * 512
    public static let gptBackupReserveBytes: UInt64 = 34 * 512
    public static let gptUsableEndAlignmentBytes: UInt64 = 4_096
    public static let replaceESPLabel = "EFI - OMARC"
    public static let linuxFilesystemType = "Linux Filesystem"
    public static let stubSizeRanges: [ClosedRange<UInt64>] = [
      2_300_000_000...2_700_000_000,
      5_800_000_000...6_200_000_000,
    ]
    public static let stubMaximumSystemUsageBytes: UInt64 = 1_000_000_000

    public let diskIdentifier: String
    public let deviceTreePath: String
    public let diskSizeBytes: UInt64
    public let contentScheme: String
    public let isInternal: Bool
    public let isPhysical: Bool
    public let fileVaultEnabled: Bool
    public let macOSContainerIdentifier: String
    public let macOSContainerUUID: String
    public let macOSPhysicalStoreIdentifier: String
    public let macOSPhysicalStoreUUID: String
    public let macOSContainerSizeBytes: UInt64
    public let macOSContainerCeilingBytes: UInt64
    public let macOSContainerFreeBytes: UInt64
    public let macOSPhysicalStoreSizeBytes: UInt64
    public let macOSResizeLimits: APFSResizeLimits
    public let partitions: [StoragePartition]
    public let containers: [StorageAPFSContainer]
    public let snapshotConstraint: APFSSnapshotConstraint?

    public init(
      diskIdentifier: String,
      deviceTreePath: String = "",
      diskSizeBytes: UInt64,
      contentScheme: String = "GUID_partition_scheme",
      isInternal: Bool,
      isPhysical: Bool = true,
      fileVaultEnabled: Bool,
      macOSContainerIdentifier: String,
      macOSContainerUUID: String,
      macOSPhysicalStoreIdentifier: String,
      macOSPhysicalStoreUUID: String,
      macOSContainerSizeBytes: UInt64,
      macOSContainerCeilingBytes: UInt64,
      macOSContainerFreeBytes: UInt64,
      macOSPhysicalStoreSizeBytes: UInt64,
      macOSResizeLimits: APFSResizeLimits,
      partitions: [StoragePartition],
      containers: [StorageAPFSContainer],
      snapshotConstraint: APFSSnapshotConstraint? = nil
    ) {
      self.diskIdentifier = diskIdentifier
      self.deviceTreePath = deviceTreePath
      self.diskSizeBytes = diskSizeBytes
      self.contentScheme = contentScheme
      self.isInternal = isInternal
      self.isPhysical = isPhysical
      self.fileVaultEnabled = fileVaultEnabled
      self.macOSContainerIdentifier = macOSContainerIdentifier
      self.macOSContainerUUID = macOSContainerUUID
      self.macOSPhysicalStoreIdentifier = macOSPhysicalStoreIdentifier
      self.macOSPhysicalStoreUUID = macOSPhysicalStoreUUID
      self.macOSContainerSizeBytes = macOSContainerSizeBytes
      self.macOSContainerCeilingBytes = macOSContainerCeilingBytes
      self.macOSContainerFreeBytes = macOSContainerFreeBytes
      self.macOSPhysicalStoreSizeBytes = macOSPhysicalStoreSizeBytes
      self.macOSResizeLimits = macOSResizeLimits
      self.partitions = partitions.sorted { $0.offsetBytes < $1.offsetBytes }
      self.containers = containers
      self.snapshotConstraint = snapshotConstraint
    }

    public var isGPT: Bool {
      contentScheme == "GUID_partition_scheme"
    }

    public var trappedContainerBytes: UInt64 {
      macOSPhysicalStoreSizeBytes > macOSContainerCeilingBytes
        ? macOSPhysicalStoreSizeBytes - macOSContainerCeilingBytes : 0
    }

    /// Shrinkable headroom relative to `MinimumSizeNoGuard` when reported by
    /// `diskutil apfs resizeContainer limits -plist`.
    public var noGuardShrinkableBytes: UInt64? {
      macOSResizeLimits.minimumNoGuardSizeBytes.map { minimum in
        macOSContainerSizeBytes > minimum ? macOSContainerSizeBytes - minimum : 0
      }
    }

    public var macOSContainer: StorageAPFSContainer? {
      containers.first { $0.physicalStoreIdentifier == macOSPhysicalStoreIdentifier }
    }

    public func container(forPhysicalStore identifier: String) -> StorageAPFSContainer? {
      containers.first { $0.physicalStoreIdentifier == identifier }
    }

    /// Projection to the existing `APFSStorageInspection` value type without
    /// running any additional `diskutil` calls.
    public var apfsStorageInspection: APFSStorageInspection {
      APFSStorageInspection(
        containerIdentifier: macOSContainerIdentifier,
        physicalStoreIdentifier: macOSPhysicalStoreIdentifier,
        isInternal: isInternal,
        containerSizeBytes: macOSContainerSizeBytes,
        containerFreeBytes: macOSContainerFreeBytes,
        minimumPreferredSizeBytes: macOSResizeLimits.minimumPreferredSizeBytes,
        physicalStoreSizeBytes: macOSPhysicalStoreSizeBytes,
        containerCeilingBytes: macOSContainerCeilingBytes
      )
    }

    /// Computes the trapped-container partition topology directly from the
    /// already-captured GPT layout, matching `AppleSiliconHostInspector.trappedTopology`.
    public var trappedTopology: MacOSTrappedTopology {
      guard isInternal, isPhysical, isGPT, !partitions.isEmpty else {
        return .unreadable
      }
      guard
        let macOSIndex = partitions.firstIndex(where: {
          $0.identifier == macOSPhysicalStoreIdentifier && $0.contentType == "Apple_APFS"
        }),
        let recoveryIndex = partitions.lastIndex(where: {
          $0.contentType == "Apple_APFS_Recovery"
        })
      else {
        return .unexpectedLayout
      }
      if recoveryIndex > macOSIndex + 1 {
        return .middlePartitionsPresent
      }
      guard partitions.count == 3,
        macOSIndex == 1,
        recoveryIndex == 2,
        partitions[0].contentType == "Apple_APFS_ISC"
      else {
        return .unexpectedLayout
      }
      let macOS = partitions[1]
      let recovery = partitions[2]
      guard !macOS.offsetBytes.addingReportingOverflow(macOS.sizeBytes).overflow,
        recovery.offsetBytes >= macOS.endBytes
      else {
        return .unreadable
      }
      return .directToRecovery(trailingFreeBytes: recovery.offsetBytes - macOS.endBytes)
    }

    /// Usable GPT byte range matching upstream `DiskUtil.get_disk_usable_range`.
    public var usableGPTRange: (start: UInt64, end: UInt64)? {
      guard diskSizeBytes > Self.gptHeaderReserveBytes + Self.gptBackupReserveBytes else {
        return nil
      }
      let rawEnd = diskSizeBytes - Self.gptBackupReserveBytes
      let alignedEnd = rawEnd - (rawEnd % Self.gptUsableEndAlignmentBytes)
      guard alignedEnd > Self.gptHeaderReserveBytes else {
        return nil
      }
      return (Self.gptHeaderReserveBytes, alignedEnd)
    }

    /// Ordered partitions interleaved with synthesized free-space gaps strictly
    /// greater than `freeSpaceThresholdBytes` (16 MiB), matching
    /// upstream `DiskUtil.get_partitions`.
    public var diskSegments: [StorageDiskSegment] {
      guard !partitions.isEmpty, let range = usableGPTRange else {
        return partitions.map { .partition($0) }
      }
      var segments = [StorageDiskSegment]()
      var cursor = range.start
      var previousIdentifier = diskIdentifier
      for partition in partitions {
        if partition.offsetBytes > cursor,
          partition.offsetBytes - cursor > Self.freeSpaceThresholdBytes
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
        cursor = partition.endBytes
      }
      if range.end > cursor,
        range.end - cursor > Self.freeSpaceThresholdBytes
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

    /// Recognizes complete 4-partition installs matching
    /// `omarchy_planner.py:collect_existing_installs`.
    ///
    /// When `includeUnmountedStubCandidates` is false (default for exact
    /// inventory parity), only mounted-verified stubs match. When true (used
    /// for existing-install refusal recognition on live Macs where Omarchy's
    /// stub container is not mounted at boot), unmounted APFS volume groups
    /// matching `osLabel` and followed by `EFI - OMARC` + two Linux partitions
    /// are also recognized.
    public func completeExistingInstalls(
      osLabel: String = "Omarchy",
      includeUnmountedStubCandidates: Bool = false
    ) -> [RecognizedExistingInstall] {
      guard !osLabel.isEmpty else {
        return []
      }
      let segments = diskSegments
      var installs = [RecognizedExistingInstall]()
      for index in segments.indices {
        guard case .partition(let part) = segments[index],
          part.contentType.hasPrefix("Apple_APFS"),
          part.contentType != "Apple_APFS_Recovery",
          part.contentType != "Apple_APFS_ISC",
          let container = container(forPhysicalStore: part.identifier)
        else {
          continue
        }
        let matchingStubs = container.osInstallations.filter { install in
          let matchesStub =
            install.isVerifiedStub
            || (includeUnmountedStubCandidates
              && (install.isUnmountedUnverified || install.isUnreadablePermissionDenied))
          return matchesStub && install.label == osLabel
        }
        guard matchingStubs.count == 1 else {
          continue
        }
        guard index + 4 <= segments.count else {
          continue
        }
        guard case .partition(let esp) = segments[index + 1],
          case .partition(let boot) = segments[index + 2],
          case .partition(let root) = segments[index + 3]
        else {
          continue
        }
        guard esp.volumeName == Self.replaceESPLabel,
          boot.contentType == Self.linuxFilesystemType,
          root.contentType == Self.linuxFilesystemType,
          !part.uuid.isEmpty, !esp.uuid.isEmpty, !boot.uuid.isEmpty, !root.uuid.isEmpty
        else {
          continue
        }
        var start = part.offsetBytes
        if index > 0, case .freeSpace(_, let prevOffset, _) = segments[index - 1] {
          start = prevOffset
        }
        var end = root.endBytes
        if index + 4 < segments.count,
          case .freeSpace(_, let nextOffset, let nextSize) = segments[index + 4]
        {
          end = nextOffset + nextSize
        }
        installs.append(
          RecognizedExistingInstall(
            stubPartition: part,
            espPartition: esp,
            bootPartition: boot,
            rootPartition: root,
            volumeGroupUUID: matchingStubs[0].volumeGroupUUID,
            label: osLabel,
            absorbedStartOffsetBytes: start,
            absorbedEndOffsetBytes: end
          )
        )
      }
      return installs
    }

    /// Install-policy recognition distinguishing clean disks, trapped
    /// containers, complete installs, bare stubs, and partial remnants.
    ///
    /// Scans all non-system GPT partitions for Omarchy markers regardless of
    /// whether macOS is at index 1 or Apple Recovery is last.
    public func recognizeForInstall(
      osLabel: String = "Omarchy"
    ) -> StorageInstallRecognition {
      if trappedContainerBytes > 0 {
        return .trappedContainer(
          trappedBytes: trappedContainerBytes,
          topology: trappedTopology
        )
      }
      let complete = completeExistingInstalls(
        osLabel: osLabel,
        includeUnmountedStubCandidates: true
      )
      if !complete.isEmpty {
        return .completeInstalls(complete)
      }
      let nonSystemPartitions = partitions.filter { partition in
        partition.identifier != macOSPhysicalStoreIdentifier
          && partition.contentType != "Apple_APFS_ISC"
          && partition.contentType != "Apple_APFS_Recovery"
      }
      guard !nonSystemPartitions.isEmpty else {
        return .clean
      }
      if nonSystemPartitions.count == 1,
        let bareVolumeName = bareStubVolumeName(
          for: nonSystemPartitions[0],
          expectedLabel: osLabel
        )
      {
        return .bareStub(partition: nonSystemPartitions[0], volumeName: bareVolumeName)
      }
      let hasPartialMarkers = nonSystemPartitions.contains { partition in
        if partition.contentType == "EFI" && partition.volumeName == Self.replaceESPLabel {
          return true
        }
        if let container = container(forPhysicalStore: partition.identifier) {
          if container.osInstallations.contains(where: {
            ($0.isVerifiedStub || $0.isUnmountedUnverified || $0.isUnreadablePermissionDenied)
              && $0.label == osLabel
          }) {
            return true
          }
          if bareStubVolumeName(for: partition, expectedLabel: osLabel) != nil
            || hasUnroledStubVolumeMarker(for: partition, expectedLabel: osLabel)
          {
            return true
          }
        }
        return false
      }
      if hasPartialMarkers {
        return .partialInstall(partitions: nonSystemPartitions)
      }
      return .clean
    }

    /// Lossless bridge into `OmarchyRemovalRecognition`'s strict removal policy
    /// (`RemovalLayout.recognize(...)`), keeping removal proof and journal
    /// requirements cleanly separated from install planning.
    func removalSnapshot() -> RemovalSnapshot? {
      guard isInternal, isPhysical, isGPT, !partitions.isEmpty,
        !macOSPhysicalStoreUUID.isEmpty, !macOSContainerUUID.isEmpty
      else {
        return nil
      }
      let removalPartitions = partitions.map {
        RemovalPartition(
          identifier: $0.identifier,
          uuid: $0.uuid,
          type: $0.contentType,
          offset: $0.offsetBytes,
          size: $0.sizeBytes,
          name: $0.volumeName
        )
      }
      let removalContainers = containers.map { container in
        RemovalContainer(
          uuid: container.containerUUID,
          storeUUID: container.physicalStoreUUID,
          volumes: container.volumes.map { volume in
            RemovalVolume(
              uuid: volume.uuid,
              name: volume.name,
              roles: volume.roles,
              group: volume.volumeGroupUUID,
              identifier: volume.identifier
            )
          }.sorted { $0.uuid < $1.uuid }
        )
      }.sorted { $0.uuid < $1.uuid }
      return RemovalSnapshot(
        disk: diskIdentifier,
        devicePath: deviceTreePath,
        diskSize: diskSizeBytes,
        macOSStoreUUID: macOSPhysicalStoreUUID,
        macOSContainerUUID: macOSContainerUUID,
        partitions: removalPartitions,
        containers: removalContainers,
        macOSContainerCeiling: macOSContainerCeilingBytes,
        macOSContainerFree: macOSContainerFreeBytes
      )
    }

    /// Whether `RemovalLayout.recognize` accepts this topology as a removable
    /// installation or bare stub rather than refusing it as foreign or partial.
    public var removalCanAcceptIncompleteLayout: Bool {
      guard let snapshot = removalSnapshot(),
        let layout = try? RemovalLayout.recognize(snapshot)
      else {
        return false
      }
      switch layout {
      case .installation, .bareStub:
        return true
      case .freeSpace, .trappedSpace:
        return false
      }
    }

    private func bareStubVolumeName(
      for partition: StoragePartition,
      expectedLabel: String
    ) -> String? {
      guard partition.contentType == "Apple_APFS",
        Self.stubSizeRanges.contains(where: { $0.contains(partition.sizeBytes) }),
        let container = container(forPhysicalStore: partition.identifier),
        let match = APFSBareStubVolumeRule.matchBareStub(
          in: container.volumes,
          expectedName: expectedLabel,
          name: \.name,
          roles: \.roles,
          volumeGroupUUID: \.volumeGroupUUID
        )
      else {
        return nil
      }
      return match.primary.name
    }

    /// Matches a stub-sized APFS container holding an unroled, ungrouped volume
    /// named `expectedLabel` alongside unexpected companion volumes (such as
    /// two `Update` volumes or a grouped `Update` volume) that
    /// `bareStubVolumeName` intentionally rejects. Routing these into
    /// `.partialInstall` blocks Welcome from shrinking macOS a second time
    /// while `RemovalLayout` stays strict (Remove remains disabled).
    private func hasUnroledStubVolumeMarker(
      for partition: StoragePartition,
      expectedLabel: String
    ) -> Bool {
      guard partition.contentType == "Apple_APFS",
        Self.stubSizeRanges.contains(where: { $0.contains(partition.sizeBytes) }),
        let container = container(forPhysicalStore: partition.identifier)
      else {
        return false
      }
      return container.volumes.contains {
        APFSBareStubVolumeRule.isUnroled($0.roles)
          && APFSBareStubVolumeRule.isUngrouped($0.volumeGroupUUID)
          && $0.name == expectedLabel
      }
    }
  }

  /// Fixed read-only `diskutil` commands allowed for `StorageTopologyProbe`.
  enum StorageTopologyCommand: Equatable, Sendable {
    case rootDiskInfo
    case internalPhysicalDisks
    case diskInfo(APFSContainerIdentifier)
    case partitionInfo(APFSVolumeIdentifier)
    case apfsListAll
    case apfsListVolumeGroupsAll
    case apfsResizeLimits(APFSContainerIdentifier)
    case apfsListSnapshots(APFSVolumeIdentifier)

    var arguments: [String] {
      switch self {
      case .rootDiskInfo:
        ["info", "-plist", "/"]
      case .internalPhysicalDisks:
        ["list", "-plist", "internal", "physical"]
      case .diskInfo(let disk):
        ["info", "-plist", disk.rawValue]
      case .partitionInfo(let partition):
        ["info", "-plist", partition.rawValue]
      case .apfsListAll:
        ["apfs", "list", "-plist"]
      case .apfsListVolumeGroupsAll:
        ["apfs", "listVolumeGroups", "-plist"]
      case .apfsResizeLimits(let container):
        ["apfs", "resizeContainer", container.rawValue, "limits", "-plist"]
      case .apfsListSnapshots(let volume):
        ["apfs", "listSnapshots", volume.rawValue, "-plist"]
      }
    }

    var auditName: String {
      switch self {
      case .rootDiskInfo:
        "diskutil-info-root"
      case .internalPhysicalDisks:
        "diskutil-list-internal-physical"
      case .diskInfo:
        "diskutil-info-disk"
      case .partitionInfo:
        "diskutil-info-partition"
      case .apfsListAll:
        "diskutil-apfs-list-all"
      case .apfsListVolumeGroupsAll:
        "diskutil-apfs-list-volume-groups"
      case .apfsResizeLimits:
        "diskutil-apfs-resize-limits"
      case .apfsListSnapshots:
        "diskutil-apfs-list-snapshots"
      }
    }
  }

  protocol StorageTopologyCommandRunning: Sendable {
    func run(_ command: StorageTopologyCommand) throws -> Data
  }

  struct FoundationStorageTopologyCommandRunner: StorageTopologyCommandRunning {
    let timeout: TimeInterval

    init(timeout: TimeInterval = FoundationReadOnlyMacCommandRunner.defaultTimeout) {
      self.timeout = timeout
    }

    func run(_ command: StorageTopologyCommand) throws -> Data {
      do {
        return try BoundedProcessRunner.run(
          executable: "/usr/sbin/diskutil",
          arguments: command.arguments,
          timeout: timeout
        )
      } catch BoundedProcessError.timedOut(let limit) {
        throw AppleSiliconHostInspectionError.commandTimedOut(command.auditName, limit)
      } catch BoundedProcessError.nonZeroExit(let status, _) {
        throw AppleSiliconHostInspectionError.commandFailed(command.auditName, status)
      } catch {
        throw AppleSiliconHostInspectionError.invalidCommandResponse(command.auditName)
      }
    }
  }

  /// Result of probing `/Library` on a mounted APFS System volume.
  enum MountedSystemLibraryState: Equatable, Sendable {
    case present
    case absent
    case unreadablePermissionDenied
  }

  /// Result of reading `SystemVersion*.plist` on a mounted APFS System volume,
  /// distinguishing genuinely absent plists (`ENOENT`) from permission-denied
  /// reads (`EACCES`/`EPERM`) that root Python (`osenum.py:218-233`) can read.
  enum MountedSystemVersionResult: Equatable, Sendable {
    case found(String)
    case notFound
    case unreadablePermissionDenied
  }

  /// Optional read-only check on already-mounted APFS System volumes so live
  /// probing can verify `/Library` and `SystemVersion.plist` without ever
  /// mounting unmounted volumes.
  protocol MountedSystemVolumeInspecting: Sendable {
    func libraryState(atMountPoint mountPoint: String) -> MountedSystemLibraryState
    func productVersionResult(atMountPoint mountPoint: String) -> MountedSystemVersionResult
  }

  struct FoundationMountedSystemVolumeInspector: MountedSystemVolumeInspecting {
    func libraryState(atMountPoint mountPoint: String) -> MountedSystemLibraryState {
      let path = URL(fileURLWithPath: mountPoint, isDirectory: true)
        .appendingPathComponent("Library", isDirectory: true).path
      var status = stat()
      if stat(path, &status) == 0 {
        return .present
      }
      if errno == ENOENT || errno == ENOTDIR {
        return .absent
      }
      return .unreadablePermissionDenied
    }

    func productVersionResult(atMountPoint mountPoint: String) -> MountedSystemVersionResult {
      let base = URL(fileURLWithPath: mountPoint, isDirectory: true)
        .appendingPathComponent("System/Library/CoreServices", isDirectory: true)
      for name in ["SystemVersion.plist", "SystemVersion-disabled.plist"] {
        let url = base.appendingPathComponent(name, isDirectory: false)
        let fd = Darwin.open(url.path, O_RDONLY | O_CLOEXEC)
        if fd < 0 {
          if errno == ENOENT || errno == ENOTDIR {
            continue
          }
          // `EACCES` / `EPERM` (e.g. a stub created under a private umask):
          // root execution can still read this plist, so do not collapse it to
          // `version = nil`!
          return .unreadablePermissionDenied
        }
        defer { Darwin.close(fd) }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
        guard let data = try? handle.read(upToCount: 1_048_576),
          let plist = try? PropertyListSerialization.propertyList(from: data, format: nil)
            as? [String: Any],
          let version = plist["ProductVersion"] as? String,
          !version.isEmpty
        else {
          return .notFound
        }
        return .found(version)
      }
      return .notFound
    }
  }

  /// Captures the complete internal disk, GPT partition map, APFS containers,
  /// volume groups, resize limits (`MinimumSizePreferred` + `MinimumSizeNoGuard`),
  /// and optional APFS snapshot constraints in a single read-only pass.
  public struct StorageTopologyProbe: Sendable {
    private let commands: any StorageTopologyCommandRunning
    private let mountedVolumes: any MountedSystemVolumeInspecting
    private let operatingSystemVersion: @Sendable () -> String

    public init() {
      commands = FoundationStorageTopologyCommandRunner()
      mountedVolumes = FoundationMountedSystemVolumeInspector()
      operatingSystemVersion = {
        let version = ProcessInfo.processInfo.operatingSystemVersion
        if version.patchVersion > 0 {
          return "\(version.majorVersion).\(version.minorVersion).\(version.patchVersion)"
        }
        return "\(version.majorVersion).\(version.minorVersion)"
      }
    }

    init(
      commands: any StorageTopologyCommandRunning,
      mountedVolumes: any MountedSystemVolumeInspecting = FoundationMountedSystemVolumeInspector(),
      operatingSystemVersion: @escaping @Sendable () -> String = { "15.6" }
    ) {
      self.commands = commands
      self.mountedVolumes = mountedVolumes
      self.operatingSystemVersion = operatingSystemVersion
    }

    public func probe(includeSnapshots: Bool = false) throws -> StorageTopology {
      let root = try propertyList(
        try commands.run(.rootDiskInfo),
        command: "diskutil-info-root"
      )
      let containerName = try string("APFSContainerReference", in: root)
      guard let rootContainerID = APFSContainerIdentifier(containerName) else {
        throw AppleSiliconHostInspectionError.unsafeContainerIdentifier(containerName)
      }
      guard let stores = root["APFSPhysicalStores"] as? [[String: Any]],
        stores.count == 1,
        let physicalStoreName = stores[0]["APFSPhysicalStore"] as? String,
        let physicalStoreID = APFSVolumeIdentifier(physicalStoreName)
      else {
        throw AppleSiliconHostInspectionError.invalidCommandResponse(
          "diskutil-info-root.APFSPhysicalStores"
        )
      }

      let isInternal = try boolean("Internal", in: root)
      let fileVault = try boolean("FileVault", in: root)
      let rootContainerSize = try unsignedInteger("APFSContainerSize", in: root)
      let rootContainerFree = try unsignedInteger("APFSContainerFree", in: root)
      let rootVolumeGroupUUID = try string("APFSVolumeGroupID", in: root)
      guard !rootVolumeGroupUUID.isEmpty else {
        throw AppleSiliconHostInspectionError.invalidCommandResponse("diskutil.APFSVolumeGroupID")
      }

      let rootLimitsPlist = try propertyList(
        try commands.run(.apfsResizeLimits(rootContainerID)),
        command: "diskutil-apfs-resize-limits"
      )
      let rootLimits = try parseResizeLimits(rootLimitsPlist)

      let apfsListPlist = try propertyList(
        try commands.run(.apfsListAll),
        command: "diskutil-apfs-list-all"
      )
      guard let rawContainers = apfsListPlist["Containers"] as? [[String: Any]] else {
        throw AppleSiliconHostInspectionError.invalidCommandResponse(
          "diskutil-apfs-list-all.Containers"
        )
      }
      guard
        let rawRootContainer = rawContainers.first(where: {
          ($0["ContainerReference"] as? String) == rootContainerID.rawValue
        })
      else {
        throw AppleSiliconHostInspectionError.invalidCommandResponse(
          "diskutil-apfs-list-all.RootContainer"
        )
      }
      let rootContainerUUID = try string("APFSContainerUUID", in: rawRootContainer)
      let rootContainerCeiling = try unsignedInteger("CapacityCeiling", in: rawRootContainer)

      let physicalStoreInfo = try propertyList(
        try commands.run(.partitionInfo(physicalStoreID)),
        command: "diskutil-info-partition"
      )
      let physicalStoreSize = try unsignedInteger("Size", in: physicalStoreInfo)
      let physicalStoreUUID = (physicalStoreInfo["DiskUUID"] as? String) ?? ""
      let parentWholeDisk = try string("ParentWholeDisk", in: physicalStoreInfo)
      guard let parentDiskID = APFSContainerIdentifier(parentWholeDisk) else {
        throw AppleSiliconHostInspectionError.unsafeContainerIdentifier(parentWholeDisk)
      }

      let isTrapped = physicalStoreSize > rootContainerCeiling
      let maxAllowedMinimum =
        isTrapped ? max(rootContainerSize, physicalStoreSize) : rootContainerSize
      guard rootContainerSize > 0, rootContainerCeiling > 0, physicalStoreSize > 0,
        physicalStoreSize >= rootContainerCeiling,
        rootContainerFree <= rootContainerSize
      else {
        throw AppleSiliconHostInspectionError.inconsistentResizeMetrics(
          "inconsistent macOS container size metrics"
        )
      }
      // Match `omarchy_asahi.py:1885-1899`: accept `MinimumSizeNoGuard > MinimumSizePreferred`
      // as long as both are strictly within `1...maxAllowedMinimum`, and surface
      // inconsistent resize limits via `.inconsistentResizeMetrics` so
      // `PlainLanguage` renders the dedicated resize-metrics remediation card.
      let noGuardValid =
        rootLimits.minimumNoGuardSizeBytes.map {
          $0 > 0 && $0 <= maxAllowedMinimum
        } ?? true
      let currentValid =
        rootLimits.currentSizeBytes.map {
          $0 > 0
            && (isTrapped
              ? ($0 == rootContainerCeiling || $0 == physicalStoreSize)
              : $0 == rootContainerCeiling)
        } ?? true
      let containerCurrentValid =
        rootLimits.containerCurrentSizeBytes.map { $0 == rootContainerCeiling } ?? true
      guard rootLimits.minimumPreferredSizeBytes > 0,
        rootLimits.minimumPreferredSizeBytes <= maxAllowedMinimum,
        noGuardValid,
        currentValid,
        containerCurrentValid
      else {
        throw AppleSiliconHostInspectionError.inconsistentResizeMetrics(
          "inconsistent macOS resize metrics"
        )
      }

      let volumeGroupsPlist = try propertyList(
        try commands.run(.apfsListVolumeGroupsAll),
        command: "diskutil-apfs-list-volume-groups"
      )
      let volumeGroupMap = parseVolumeGroups(volumeGroupsPlist)

      if !isInternal {
        let rootContainer = try buildContainer(
          from: rawRootContainer,
          storeIdentifier: physicalStoreName,
          storeUUID: physicalStoreUUID,
          isBootedMacOS: true,
          bootedVolumeGroupUUID: rootVolumeGroupUUID,
          volumeGroupsByContainer: volumeGroupMap,
          resizeLimits: rootLimits
        )
        return StorageTopology(
          diskIdentifier: parentWholeDisk,
          deviceTreePath: (physicalStoreInfo["DeviceTreePath"] as? String) ?? "",
          diskSizeBytes: physicalStoreSize,
          contentScheme: "GUID_partition_scheme",
          isInternal: false,
          isPhysical: false,
          fileVaultEnabled: fileVault,
          macOSContainerIdentifier: rootContainerID.rawValue,
          macOSContainerUUID: rootContainerUUID,
          macOSPhysicalStoreIdentifier: physicalStoreName,
          macOSPhysicalStoreUUID: physicalStoreUUID,
          macOSContainerSizeBytes: rootContainerSize,
          macOSContainerCeilingBytes: rootContainerCeiling,
          macOSContainerFreeBytes: rootContainerFree,
          macOSPhysicalStoreSizeBytes: physicalStoreSize,
          macOSResizeLimits: rootLimits,
          partitions: [],
          containers: [rootContainer],
          snapshotConstraint: nil
        )
      }

      let internalList = try propertyList(
        try commands.run(.internalPhysicalDisks),
        command: "diskutil-list-internal-physical"
      )
      guard let allDisks = internalList["AllDisksAndPartitions"] as? [[String: Any]] else {
        throw AppleSiliconHostInspectionError.invalidCommandResponse(
          "diskutil-list-internal-physical.AllDisksAndPartitions"
        )
      }
      let matchingDisks = allDisks.filter {
        ($0["DeviceIdentifier"] as? String) == parentWholeDisk
      }
      guard matchingDisks.count == 1 else {
        throw AppleSiliconHostInspectionError.invalidCommandResponse(
          "diskutil-list-internal-physical.Disk"
        )
      }
      let diskEntry = matchingDisks[0]
      let diskInfo = try propertyList(
        try commands.run(.diskInfo(parentDiskID)),
        command: "diskutil-info-disk"
      )
      let diskInternal = try boolean("Internal", in: diskInfo)
      let wholeDisk = try boolean("WholeDisk", in: diskInfo)
      let virtualOrPhysical = (diskInfo["VirtualOrPhysical"] as? String) ?? ""
      guard diskInternal, wholeDisk, ["Physical", "Unknown"].contains(virtualOrPhysical) else {
        throw AppleSiliconHostInspectionError.unsupportedStorage("non-physical-system-disk")
      }
      let contentScheme = try string("Content", in: diskEntry)
      let diskSizeBytes = try unsignedInteger("Size", in: diskEntry)
      guard diskSizeBytes > 0 else {
        throw AppleSiliconHostInspectionError.invalidCommandResponse("diskutil-disk-size")
      }
      let infoSize = try unsignedInteger("Size", in: diskInfo)
      guard infoSize == diskSizeBytes else {
        throw AppleSiliconHostInspectionError.invalidCommandResponse("diskutil-disk-size-mismatch")
      }
      let deviceTreePath = (diskInfo["DeviceTreePath"] as? String) ?? ""
      guard let rawPartitions = diskEntry["Partitions"] as? [[String: Any]],
        !rawPartitions.isEmpty
      else {
        throw AppleSiliconHostInspectionError.invalidCommandResponse(
          "diskutil-list-internal-physical.Partitions"
        )
      }
      guard rawPartitions.count <= 32 else {
        throw AppleSiliconHostInspectionError.unsupportedStorage("too-many-partitions")
      }
      // Match `.28/diskutil.py:96-97`: verify `Partitions[0]["Content"] == "Apple_APFS_ISC"`
      // on the raw `diskutil list -plist` partition entry before sorting.
      if contentScheme == "GUID_partition_scheme" {
        guard (rawPartitions[0]["Content"] as? String) == "Apple_APFS_ISC" else {
          throw AppleSiliconHostInspectionError.unsupportedStorage("missing-apple-apfs-isc")
        }
      }

      var partitions = [StoragePartition]()
      var seenPartitionIdentifiers = Set<String>()
      for rawPartition in rawPartitions {
        let partName = try string("DeviceIdentifier", in: rawPartition)
        guard let partID = APFSVolumeIdentifier(partName) else {
          throw AppleSiliconHostInspectionError.invalidCommandResponse(
            "diskutil-partition-identifier"
          )
        }
        guard seenPartitionIdentifiers.insert(partName).inserted else {
          throw AppleSiliconHostInspectionError.invalidCommandResponse(
            "diskutil-duplicate-partition"
          )
        }
        let info: [String: Any]
        if partName == physicalStoreName {
          info = physicalStoreInfo
        } else {
          info = try propertyList(
            try commands.run(.partitionInfo(partID)),
            command: "diskutil-info-partition"
          )
        }
        guard (info["ParentWholeDisk"] as? String) == parentWholeDisk else {
          throw AppleSiliconHostInspectionError.invalidCommandResponse(
            "diskutil-partition-parent"
          )
        }
        let offset = try unsignedInteger("PartitionMapPartitionOffset", in: info)
        let size = try unsignedInteger("Size", in: info)
        guard size > 0, !offset.addingReportingOverflow(size).overflow else {
          throw AppleSiliconHostInspectionError.unsupportedStorage("invalid-partition-extent")
        }
        partitions.append(
          StoragePartition(
            identifier: partName,
            uuid: (info["DiskUUID"] as? String) ?? "",
            contentType: try string("Content", in: info),
            offsetBytes: offset,
            sizeBytes: size,
            volumeName: (info["VolumeName"] as? String) ?? ""
          )
        )
      }
      partitions.sort { $0.offsetBytes < $1.offsetBytes }
      guard zip(partitions, partitions.dropFirst()).allSatisfy({ $0.endBytes <= $1.offsetBytes }),
        partitions.last.map({ $0.endBytes <= diskSizeBytes }) ?? false
      else {
        throw AppleSiliconHostInspectionError.unsupportedStorage("overlapping-partitions")
      }
      guard
        partitions.contains(where: {
          $0.identifier == physicalStoreName && $0.contentType == "Apple_APFS"
        })
      else {
        throw AppleSiliconHostInspectionError.unsupportedStorage("missing-macos-physical-store")
      }
      if contentScheme == "GUID_partition_scheme" {
        guard partitions[0].contentType == "Apple_APFS_ISC" else {
          throw AppleSiliconHostInspectionError.unsupportedStorage("missing-apple-apfs-isc")
        }
      }

      let isEdu128GB = diskSizeBytes < 150 * 1024 * 1024 * 1024
      var containers = [StorageAPFSContainer]()
      for raw in rawContainers {
        guard let physicalStores = raw["PhysicalStores"] as? [[String: Any]] else {
          continue
        }
        let matched = physicalStores.compactMap { entry in
          partitions.first { $0.identifier == (entry["DeviceIdentifier"] as? String) }
        }
        guard matched.count == 1, physicalStores.count == 1 else {
          continue
        }
        let partition = matched[0]
        let isBootedMacOS = partition.identifier == physicalStoreName
        var container = try buildContainer(
          from: raw,
          storeIdentifier: partition.identifier,
          storeUUID: partition.uuid,
          isBootedMacOS: isBootedMacOS,
          bootedVolumeGroupUUID: rootVolumeGroupUUID,
          volumeGroupsByContainer: volumeGroupMap,
          resizeLimits: isBootedMacOS ? rootLimits : nil
        )
        // Probe resize limits for additional resizable APFS containers once
        // (matching `main.py:can_resize` + `omarchy_runtime.py:182-190`), while
        // reusing `rootLimits` for the booted macOS container without re-probing.
        if !isBootedMacOS,
          partition.contentType == "Apple_APFS",
          contentScheme == "GUID_partition_scheme",
          Self.needsResizeLimitsProbe(container: container, isEdu128GB: isEdu128GB)
        {
          guard let containerID = APFSContainerIdentifier(container.containerReference) else {
            throw AppleSiliconHostInspectionError.unsafeContainerIdentifier(
              container.containerReference
            )
          }
          let limitsData = try commands.run(.apfsResizeLimits(containerID))
          let limitsPlist = try propertyList(
            limitsData,
            command: "diskutil-apfs-resize-limits"
          )
          let limits = try parseResizeLimits(limitsPlist)
          container = StorageAPFSContainer(
            containerReference: container.containerReference,
            containerUUID: container.containerUUID,
            physicalStoreIdentifier: container.physicalStoreIdentifier,
            physicalStoreUUID: container.physicalStoreUUID,
            capacityCeilingBytes: container.capacityCeilingBytes,
            capacityFreeBytes: container.capacityFreeBytes,
            volumes: container.volumes,
            volumeGroups: container.volumeGroups,
            osInstallations: container.osInstallations,
            resizeLimits: limits
          )
        }
        containers.append(container)
      }

      let snapshotConstraint: APFSSnapshotConstraint?
      if includeSnapshots,
        let macOSContainer = containers.first(where: {
          $0.physicalStoreIdentifier == physicalStoreName
        })
      {
        snapshotConstraint = probeSnapshotConstraint(volumes: macOSContainer.volumes)
      } else {
        snapshotConstraint = nil
      }

      return StorageTopology(
        diskIdentifier: parentWholeDisk,
        deviceTreePath: deviceTreePath,
        diskSizeBytes: diskSizeBytes,
        contentScheme: contentScheme,
        isInternal: true,
        isPhysical: true,
        fileVaultEnabled: fileVault,
        macOSContainerIdentifier: rootContainerID.rawValue,
        macOSContainerUUID: rootContainerUUID,
        macOSPhysicalStoreIdentifier: physicalStoreName,
        macOSPhysicalStoreUUID: physicalStoreUUID,
        macOSContainerSizeBytes: rootContainerSize,
        macOSContainerCeilingBytes: rootContainerCeiling,
        macOSContainerFreeBytes: rootContainerFree,
        macOSPhysicalStoreSizeBytes: physicalStoreSize,
        macOSResizeLimits: rootLimits,
        partitions: partitions,
        containers: containers,
        snapshotConstraint: snapshotConstraint
      )
    }

    /// Probes APFS shrink-limiting snapshots using the already-discovered
    /// volume list on `topology`, avoiding a redundant `diskutil apfs list`.
    public func snapshotConstraint(in topology: StorageTopology) -> APFSSnapshotConstraint? {
      if let cached = topology.snapshotConstraint {
        return cached
      }
      guard topology.isInternal, let container = topology.macOSContainer else {
        return nil
      }
      return probeSnapshotConstraint(volumes: container.volumes)
    }

    static func needsResizeLimitsProbe(
      container: StorageAPFSContainer,
      isEdu128GB: Bool
    ) -> Bool {
      if container.osInstallations.contains(where: { $0.isUnreadablePermissionDenied }) {
        return false
      }
      let hasNonStubOS = container.osInstallations.contains { $0.version != nil && !$0.isStub }
      if hasNonStubOS {
        return true
      }
      // For an unmounted secondary OS container, version/stub status is unknown
      // unprivileged; probe resize limits whenever `capacityFreeBytes` exceeds
      // the lowest possible `can_resize` threshold (`1 GB + 500 MB`) so Python
      // fallback never selects a container without probed `MinimumSizeNoGuard`.
      if container.osInstallations.contains(where: { $0.isUnmountedUnverified }) {
        return container.capacityFreeBytes > 1_000_000_000 + 500_000_000
      }
      let hasAnyOS = container.osInstallations.contains { $0.version != nil }
      let minFree: UInt64 = (hasAnyOS && !isEdu128GB) ? 38_000_000_000 : 1_000_000_000
      return container.capacityFreeBytes > minFree + 500_000_000
    }

    private func probeSnapshotConstraint(
      volumes: [StorageAPFSVolume]
    ) -> APFSSnapshotConstraint? {
      var constraint: APFSSnapshotConstraint?
      for volume in volumes {
        guard let identifier = APFSVolumeIdentifier(volume.identifier),
          let data = try? commands.run(.apfsListSnapshots(identifier)),
          let listing = try? PropertyListSerialization.propertyList(
            from: data, options: [], format: nil
          ) as? [String: Any],
          let snapshots = listing["Snapshots"] as? [[String: Any]]
        else {
          continue
        }
        for snapshot in snapshots {
          guard let limiting = snapshot["LimitingContainerShrink"] as? NSNumber,
            CFGetTypeID(limiting) == CFBooleanGetTypeID(),
            limiting.boolValue
          else {
            continue
          }
          if let name = snapshot["SnapshotName"] as? String,
            name.hasPrefix("com.apple.TimeMachine."),
            name.hasSuffix(".local")
          {
            return .timeMachine
          }
          constraint = .other
        }
      }
      return constraint
    }

    private func buildContainer(
      from raw: [String: Any],
      storeIdentifier: String,
      storeUUID: String,
      isBootedMacOS: Bool,
      bootedVolumeGroupUUID: String,
      volumeGroupsByContainer: [String: [ParsedVolumeGroup]],
      resizeLimits: APFSResizeLimits?
    ) throws -> StorageAPFSContainer {
      let containerRef = try string("ContainerReference", in: raw)
      let containerUUID = try string("APFSContainerUUID", in: raw)
      let ceiling = try unsignedInteger("CapacityCeiling", in: raw)
      let free = try unsignedInteger("CapacityFree", in: raw)
      let rawVolumes = (raw["Volumes"] as? [[String: Any]]) ?? []
      let parsedGroups =
        volumeGroupsByContainer[containerRef] ?? volumeGroupsByContainer[containerUUID] ?? []

      var groupByVolumeUUID = [String: String]()
      var groupByVolumeDevice = [String: String]()
      for group in parsedGroups {
        for member in group.members {
          if let uuid = member.uuid {
            groupByVolumeUUID[uuid] = group.uuid
          }
          if let device = member.deviceIdentifier {
            groupByVolumeDevice[device] = group.uuid
          }
        }
      }

      var seenVolumeIdentifiers = Set<String>()
      let volumes: [StorageAPFSVolume] = try rawVolumes.map { item in
        let devID = try string("DeviceIdentifier", in: item)
        guard seenVolumeIdentifiers.insert(devID).inserted else {
          throw AppleSiliconHostInspectionError.invalidCommandResponse(
            "diskutil-apfs-duplicate-volume"
          )
        }
        let volUUID = try string("APFSVolumeUUID", in: item)
        let name = (item["Name"] as? String) ?? ""
        let roles = (item["Roles"] as? [String]) ?? []
        let inUse = try strictOptionalUnsignedInteger("CapacityInUse", in: item)
        let rawMount = item["MountPoint"] as? String
        let mountPoint = (rawMount?.isEmpty == false) ? rawMount : nil
        let groupUUID = groupByVolumeUUID[volUUID] ?? groupByVolumeDevice[devID]
        return StorageAPFSVolume(
          identifier: devID,
          uuid: volUUID,
          name: name,
          roles: roles,
          capacityInUseBytes: inUse,
          mountPoint: mountPoint,
          volumeGroupUUID: groupUUID
        )
      }

      let volumeGroups = parsedGroups.map { group -> StorageAPFSVolumeGroup in
        let systems = group.members.filter { $0.role == "System" }
        let datas = group.members.filter { $0.role == "Data" }
        return StorageAPFSVolumeGroup(
          uuid: group.uuid,
          systemVolumeIdentifier: systems.count == 1 ? systems[0].deviceIdentifier : nil,
          dataVolumeIdentifier: datas.count == 1 ? datas[0].deviceIdentifier : nil
        )
      }

      let osInstallations = try synthesizeOSInstallations(
        volumes: volumes,
        volumeGroups: volumeGroups,
        isBootedMacOS: isBootedMacOS,
        bootedVolumeGroupUUID: bootedVolumeGroupUUID
      )

      return StorageAPFSContainer(
        containerReference: containerRef,
        containerUUID: containerUUID,
        physicalStoreIdentifier: storeIdentifier,
        physicalStoreUUID: storeUUID,
        capacityCeilingBytes: ceiling,
        capacityFreeBytes: free,
        volumes: volumes,
        volumeGroups: volumeGroups,
        osInstallations: osInstallations,
        resizeLimits: resizeLimits
      )
    }

    // Some macOS versions omit MountPoint from apfs list even for mounted volumes.
    // Recheck identity in case the device identifier changed hands between queries.
    private func secondaryMountPoint(for volume: StorageAPFSVolume) -> String? {
      if let path = volume.mountPoint { return path }
      guard let identifier = APFSVolumeIdentifier(volume.identifier),
        let uuid = UUID(uuidString: volume.uuid),
        let data = try? commands.run(.partitionInfo(identifier)),
        let info = try? propertyList(data, command: "diskutil-info-partition"),
        info["DeviceIdentifier"] as? String == volume.identifier,
        let reportedUUID = info["VolumeUUID"] as? String,
        UUID(uuidString: reportedUUID) == uuid,
        let path = info["MountPoint"] as? String, path.hasPrefix("/"), path != "/"
      else { return nil }
      return path
    }

    private func synthesizeOSInstallations(
      volumes: [StorageAPFSVolume],
      volumeGroups: [StorageAPFSVolumeGroup],
      isBootedMacOS: Bool,
      bootedVolumeGroupUUID: String
    ) throws -> [StorageAPFSOSInstallation] {
      let preboots = volumes.filter { $0.roles == ["Preboot"] }
      let recoveries = volumes.filter { $0.roles == ["Recovery"] }
      guard preboots.count == 1, recoveries.count == 1 else {
        return []
      }
      var volumeByIdentifier = [String: StorageAPFSVolume]()
      for volume in volumes {
        guard volumeByIdentifier[volume.identifier] == nil else {
          throw AppleSiliconHostInspectionError.invalidCommandResponse(
            "diskutil-apfs-duplicate-volume"
          )
        }
        volumeByIdentifier[volume.identifier] = volume
      }
      var installations = [StorageAPFSOSInstallation]()
      for group in volumeGroups {
        guard let sysID = group.systemVolumeIdentifier,
          let dataID = group.dataVolumeIdentifier,
          let system = volumeByIdentifier[sysID],
          volumeByIdentifier[dataID] != nil
        else {
          continue
        }
        let isBootedGroup =
          isBootedMacOS
          && group.uuid.caseInsensitiveCompare(bootedVolumeGroupUUID) == .orderedSame
        let isStub: Bool
        let version: String?
        let inspectionState: StorageAPFSOSInspectionState
        if isBootedGroup {
          isStub = false
          version = operatingSystemVersion()
          inspectionState = .verifiedMounted
        } else if let mountPoint = secondaryMountPoint(for: system) {
          let libraryState = mountedVolumes.libraryState(atMountPoint: mountPoint)
          let versionResult = mountedVolumes.productVersionResult(atMountPoint: mountPoint)
          if libraryState == .unreadablePermissionDenied
            || versionResult == .unreadablePermissionDenied
          {
            // A private-umask volume readable only by root cannot be verified by
            // unprivileged Python either (`.28/osenum.py:218-233` hits the same
            // PermissionError, diverging from root execution). Distinguish it
            // from `.unmountedUnverified` so callers fail closed without fallback.
            isStub = false
            version = nil
            inspectionState = .unreadablePermissionDenied
          } else {
            isStub = (libraryState == .absent)
            if case .found(let foundVersion) = versionResult {
              version = foundVersion
            } else {
              version = nil
            }
            inspectionState = .verifiedMounted
          }
        } else {
          // Read-only probe never mounts unmounted APFS System volumes and
          // never guesses stub status or version from partition size or usage.
          isStub = false
          version = nil
          inspectionState = .unmountedUnverified
        }
        installations.append(
          StorageAPFSOSInstallation(
            volumeGroupUUID: group.uuid,
            label: system.name,
            isStub: isStub,
            version: version,
            systemVolumeIdentifier: sysID,
            dataVolumeIdentifier: dataID,
            inspectionState: inspectionState
          )
        )
      }
      return installations
    }

    private struct ParsedVolumeGroupMember {
      let role: String
      let deviceIdentifier: String?
      let uuid: String?
    }

    private struct ParsedVolumeGroup {
      let uuid: String
      let members: [ParsedVolumeGroupMember]
    }

    private func parseVolumeGroups(
      _ plist: [String: Any]?
    ) -> [String: [ParsedVolumeGroup]] {
      guard let containers = plist?["Containers"] as? [[String: Any]] else {
        return [:]
      }
      var result = [String: [ParsedVolumeGroup]]()
      for container in containers {
        let ref = container["ContainerReference"] as? String
        let uuid = container["APFSContainerUUID"] as? String
        let rawGroups = (container["VolumeGroups"] as? [[String: Any]]) ?? []
        var groups = [ParsedVolumeGroup]()
        for rawGroup in rawGroups {
          guard let groupUUID = rawGroup["APFSVolumeGroupUUID"] as? String,
            let rawMembers = rawGroup["Volumes"] as? [[String: Any]]
          else {
            continue
          }
          let members = rawMembers.compactMap { member -> ParsedVolumeGroupMember? in
            guard let role = member["Role"] as? String else { return nil }
            return ParsedVolumeGroupMember(
              role: role,
              deviceIdentifier: member["DeviceIdentifier"] as? String,
              uuid: member["DiskUUID"] as? String
            )
          }
          groups.append(ParsedVolumeGroup(uuid: groupUUID, members: members))
        }
        if let ref {
          result[ref] = groups
        }
        if let uuid {
          result[uuid] = groups
        }
      }
      return result
    }

    private func parseResizeLimits(_ plist: [String: Any]) throws -> APFSResizeLimits {
      guard
        let preferred = try strictOptionalUnsignedInteger(
          "MinimumSizePreferred",
          in: plist,
          asResizeMetric: true
        )
      else {
        throw AppleSiliconHostInspectionError.inconsistentResizeMetrics(
          "missing MinimumSizePreferred"
        )
      }
      let noGuard = try strictOptionalUnsignedInteger(
        "MinimumSizeNoGuard",
        in: plist,
        asResizeMetric: true
      )
      let current = try strictOptionalUnsignedInteger(
        "CurrentSize",
        in: plist,
        asResizeMetric: true
      )
      let containerCurrent = try strictOptionalUnsignedInteger(
        "ContainerCurrentSize",
        in: plist,
        asResizeMetric: true
      )
      let maximum = try strictOptionalUnsignedInteger(
        "MaximumSize",
        in: plist,
        asResizeMetric: true
      )
      return APFSResizeLimits(
        minimumPreferredSizeBytes: preferred,
        minimumNoGuardSizeBytes: noGuard,
        currentSizeBytes: current,
        containerCurrentSizeBytes: containerCurrent,
        maximumSizeBytes: maximum
      )
    }

    private func propertyList(
      _ data: Data,
      command: String
    ) throws -> [String: Any] {
      guard
        let value = try? PropertyListSerialization.propertyList(
          from: data,
          options: [],
          format: nil
        ) as? [String: Any]
      else {
        throw AppleSiliconHostInspectionError.invalidCommandResponse(command)
      }
      return value
    }

    private func string(_ key: String, in values: [String: Any]) throws -> String {
      guard let value = values[key] as? String else {
        throw AppleSiliconHostInspectionError.invalidCommandResponse("diskutil.\(key)")
      }
      return value
    }

    private func unsignedInteger(_ key: String, in values: [String: Any]) throws -> UInt64 {
      guard let raw = values[key], let value = parseExactUnsignedInteger(raw) else {
        throw AppleSiliconHostInspectionError.invalidCommandResponse("diskutil.\(key)")
      }
      return value
    }

    private func strictOptionalUnsignedInteger(
      _ key: String,
      in values: [String: Any],
      asResizeMetric: Bool = false
    ) throws -> UInt64? {
      guard let raw = values[key] else {
        return nil
      }
      guard let value = parseExactUnsignedInteger(raw) else {
        if asResizeMetric {
          throw AppleSiliconHostInspectionError.inconsistentResizeMetrics(
            "malformed resize metric \(key)"
          )
        }
        throw AppleSiliconHostInspectionError.invalidCommandResponse("diskutil.\(key)")
      }
      return value
    }

    private func parseExactUnsignedInteger(_ raw: Any) -> UInt64? {
      guard let number = raw as? NSNumber,
        CFGetTypeID(number) != CFBooleanGetTypeID(),
        !CFNumberIsFloatType(number)
      else {
        return nil
      }
      if number.compare(NSNumber(value: 0)) == .orderedAscending {
        return nil
      }
      return UInt64(exactly: number)
    }

    private func boolean(_ key: String, in values: [String: Any]) throws -> Bool {
      guard let value = values[key] as? NSNumber,
        CFGetTypeID(value) == CFBooleanGetTypeID()
      else {
        throw AppleSiliconHostInspectionError.invalidCommandResponse("diskutil.\(key)")
      }
      return value.boolValue
    }
  }
#endif
