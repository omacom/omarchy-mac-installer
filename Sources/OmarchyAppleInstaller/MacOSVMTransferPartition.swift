#if os(macOS)
  import Foundation
  import OmarchyMacOSVM

  public struct MacOSVMTransferPartitionReply: Codable, Equatable, Sendable {
    public let deviceIdentifier: String?
    public let created: Bool
    public let message: String?

    public init(
      deviceIdentifier: String? = nil,
      created: Bool = false,
      message: String? = nil
    ) {
      self.deviceIdentifier = deviceIdentifier
      self.created = created
      self.message = message
    }
  }

  public struct MacOSVMTransferPartitionFailure: Error, LocalizedError, Equatable, Sendable {
    public let message: String
    public var errorDescription: String? { message }

    public init(_ message: String) {
      self.message = message
    }
  }

  public enum MacOSVMTransferPartitionError: Error, LocalizedError, Equatable, Sendable {
    case invalidPhysicalStore(String)
    case wholeDiskMismatch(expected: String, actual: String)
    case invalidPrecedingIdentifier(String)
    case invalidSizeMB(UInt64)
    case nonInternalDisk(String)
    case insufficientFreeSpace(requiredBytes: UInt64)
    case partitionNotFoundAfterCreation
    case diskutilFailed(String)
    case unmountFailed(String)
    case duplicateTransferPartitions([String])
    case existingPartitionNotExFAT(String, String)
    case existingPartitionTooSmall(String, UInt64)
    case physicalStoreNotMacOSContainer(String)
    case createdPartitionMismatch(String)

    public var errorDescription: String? {
      switch self {
      case .invalidPhysicalStore(let store):
        "Unexpected disk identifier (\(store))."
      case .wholeDiskMismatch(let expected, let actual):
        "Disk layout did not match \(expected) (saw \(actual))."
      case .invalidPrecedingIdentifier(let identifier):
        "Unexpected partition identifier (\(identifier))."
      case .invalidSizeMB(let sizeMB):
        "Unexpected VMXFER partition size (\(sizeMB) MB)."
      case .nonInternalDisk(let wholeDisk):
        "Refused to create VMXFER on non-internal disk \(wholeDisk)."
      case .insufficientFreeSpace(let requiredBytes):
        "There isn’t \(MacOSVMTransferPartitionPlanner.ceilingMB(requiredBytes)) MB of free space left after Omarchy for the VMXFER partition."
      case .partitionNotFoundAfterCreation:
        "The VMXFER partition wasn’t found after creating it."
      case .diskutilFailed(let detail):
        detail.isEmpty
          ? "The VMXFER partition couldn’t be created."
          : "The VMXFER partition couldn’t be created (\(detail))."
      case .unmountFailed(let detail):
        detail.isEmpty
          ? "The VMXFER partition couldn’t be prepared for user mount."
          : "The VMXFER partition couldn’t be prepared for user mount (\(detail))."
      case .duplicateTransferPartitions(let identifiers):
        MacOSVMPartitionMapError.duplicateTransferPartitions(identifiers).errorDescription ?? ""
      case .existingPartitionNotExFAT(let identifier, let type):
        MacOSVMPartitionMapError.transferPartitionNotExFAT(identifier, type).errorDescription
          ?? ""
      case .existingPartitionTooSmall(let identifier, let sizeBytes):
        "The VMXFER partition (\(identifier)) is \(sizeBytes / 1_000_000_000) GB; the macOS VM needs at least \(MacOSVMBudget.minimumTransferPartitionBytes / 1_000_000_000) GB."
      case .physicalStoreNotMacOSContainer(let store):
        "\(store) isn’t the partition of the macOS container this Mac is running from."
      case .createdPartitionMismatch(let detail):
        "The new VMXFER partition isn’t what was asked for (\(detail))."
      }
    }
  }

  public enum MacOSVMTransferPartitionPlanner {
    public static let slicePattern = #"\Adisk[0-9]+s[0-9]+\z"#
    public static let wholeDiskPattern = #"\Adisk[0-9]+\z"#
    public static let allowedSizeMBRange: ClosedRange<UInt64> =
      minimumNewSizeMB...newSizeMB
    private static let newSizeMB = MacOSVMBudget.newTransferPartitionBytes / 1_000_000
    public static let minimumNewSizeMB: UInt64 = ceilingMB(
      MacOSVMBudget.minimumTransferPartitionBytes + alignmentSlackBytes)
    public static let minimumNewGapBytes: UInt64 =
      minimumNewSizeMB * 1_000_000 + alignmentSlackBytes
    public static let overallDeadline: Duration = .seconds(780)
    public static let alignmentSlackBytes: UInt64 = 16 * 1024 * 1024
    public static let apfsContainerContent = "Apple_APFS"
    public static let fileSystemType = "ExFAT"
    public static let volumeName = MacOSVMTransfer.volumeName

    public enum Action: Equatable, Sendable {
      case reuseExisting(MacOSVMPartition)
      case create(CreateCommand)
    }

    public struct CreateCommand: Equatable, Sendable {
      public let wholeDisk: String
      public let precedingIdentifier: String
      public let sizeMB: UInt64

      public var diskutilArguments: [String] {
        [
          "addPartition",
          precedingIdentifier,
          MacOSVMTransferPartitionPlanner.fileSystemType,
          MacOSVMTransferPartitionPlanner.volumeName,
          "\(sizeMB)M",
        ]
      }
    }

    static func ceilingMB(_ bytes: UInt64) -> UInt64 {
      bytes / 1_000_000 + (bytes % 1_000_000 == 0 ? 0 : 1)
    }

    public static func isValidSliceIdentifier(_ identifier: String) -> Bool {
      identifier.range(of: slicePattern, options: .regularExpression) != nil
    }

    public static func isValidWholeDiskIdentifier(_ identifier: String) -> Bool {
      identifier.range(of: wholeDiskPattern, options: .regularExpression) != nil
    }

    public static func validatePhysicalStore(_ physicalStore: String) throws -> String {
      guard isValidSliceIdentifier(physicalStore),
        let wholeDisk = MacOSVMPartitionMap.wholeDisk(of: physicalStore),
        isValidWholeDiskIdentifier(wholeDisk)
      else {
        throw MacOSVMTransferPartitionError.invalidPhysicalStore(physicalStore)
      }
      return wholeDisk
    }

    public static func makeCreateCommand(
      wholeDisk: String,
      precedingIdentifier: String,
      sizeMB: UInt64
    ) throws -> CreateCommand {
      guard isValidWholeDiskIdentifier(wholeDisk) else {
        throw MacOSVMTransferPartitionError.invalidPhysicalStore(wholeDisk)
      }
      guard isValidSliceIdentifier(precedingIdentifier),
        MacOSVMPartitionMap.wholeDisk(of: precedingIdentifier) == wholeDisk
      else {
        throw MacOSVMTransferPartitionError.invalidPrecedingIdentifier(precedingIdentifier)
      }
      guard allowedSizeMBRange.contains(sizeMB) else {
        throw MacOSVMTransferPartitionError.invalidSizeMB(sizeMB)
      }
      return CreateCommand(
        wholeDisk: wholeDisk,
        precedingIdentifier: precedingIdentifier,
        sizeMB: sizeMB
      )
    }

    public static func plan(
      physicalStore: String,
      map: MacOSVMPartitionMap,
      physicalStoreContent: String?
    ) throws -> Action {
      let wholeDisk = try validatePhysicalStore(physicalStore)
      guard map.wholeDisk == wholeDisk else {
        throw MacOSVMTransferPartitionError.wholeDiskMismatch(
          expected: wholeDisk, actual: map.wholeDisk)
      }
      guard map.entries.contains(where: { $0.deviceIdentifier == physicalStore }),
        physicalStoreContent == apfsContainerContent
      else {
        throw MacOSVMTransferPartitionError.physicalStoreNotMacOSContainer(physicalStore)
      }
      let existing: MacOSVMPartition?
      do {
        existing = try map.existingTransferPartition()
      } catch MacOSVMPartitionMapError.duplicateTransferPartitions(let identifiers) {
        throw MacOSVMTransferPartitionError.duplicateTransferPartitions(identifiers)
      } catch MacOSVMPartitionMapError.transferPartitionNotExFAT(let identifier, let type) {
        throw MacOSVMTransferPartitionError.existingPartitionNotExFAT(identifier, type)
      }
      if let existing {
        guard isValidSliceIdentifier(existing.deviceIdentifier),
          MacOSVMPartitionMap.wholeDisk(of: existing.deviceIdentifier) == wholeDisk
        else {
          throw MacOSVMTransferPartitionError.invalidPrecedingIdentifier(existing.deviceIdentifier)
        }
        guard existing.sizeBytes >= MacOSVMBudget.minimumTransferPartitionBytes else {
          throw MacOSVMTransferPartitionError.existingPartitionTooSmall(
            existing.deviceIdentifier, existing.sizeBytes)
        }
        return .reuseExisting(existing)
      }
      if let gap = map.gap(
        forAtLeast: MacOSVMBudget.newTransferPartitionBytes + alignmentSlackBytes,
        notAfter: physicalStore)
      {
        let sizeMB = MacOSVMBudget.newTransferPartitionBytes / 1_000_000
        let command = try makeCreateCommand(
          wholeDisk: wholeDisk, precedingIdentifier: gap.preceding, sizeMB: sizeMB)
        return .create(command)
      }
      if let gap = map.gap(forAtLeast: minimumNewGapBytes, notAfter: physicalStore) {
        let sizeMB = min(
          allowedSizeMBRange.upperBound, (gap.lengthBytes - alignmentSlackBytes) / 1_000_000)
        let command = try makeCreateCommand(
          wholeDisk: wholeDisk, precedingIdentifier: gap.preceding, sizeMB: sizeMB)
        return .create(command)
      }
      throw MacOSVMTransferPartitionError.insufficientFreeSpace(requiredBytes: minimumNewGapBytes)
    }
  }

  enum MacOSVMTransferMountOwner: Equatable, Sendable {
    case root
    case user
    case unknown
  }

  protocol MacOSVMTransferDiskOperating: Sendable {
    func bounded(by overall: Duration) -> any MacOSVMTransferDiskOperating
    func partitionMap(forWholeDisk wholeDisk: String) throws -> MacOSVMPartitionMap
    func runningMacOSPhysicalStores() throws -> [String]
    func partitionContent(of identifier: String) throws -> String?
    func addPartition(_ command: MacOSVMTransferPartitionPlanner.CreateCommand) throws
    func mountPoint(of identifier: String) throws -> String?
    func mountOwner(_ mountPoint: String, of identifier: String) -> MacOSVMTransferMountOwner
    func unmount(_ identifier: String, allowingForce: Bool) throws
  }

  struct MacOSVMTransferPartitionManager: Sendable {
    private let disks: any MacOSVMTransferDiskOperating

    init(disks: any MacOSVMTransferDiskOperating) {
      self.disks = disks
    }

    func ensure(physicalStore: String) throws -> MacOSVMTransferPartitionReply {
      try Self(disks: disks.bounded(by: MacOSVMTransferPartitionPlanner.overallDeadline))
        .ensureWithinDeadline(physicalStore: physicalStore)
    }

    private func ensureWithinDeadline(physicalStore: String) throws
      -> MacOSVMTransferPartitionReply
    {
      let wholeDisk = try MacOSVMTransferPartitionPlanner.validatePhysicalStore(physicalStore)
      guard try disks.runningMacOSPhysicalStores() == [physicalStore] else {
        throw MacOSVMTransferPartitionError.physicalStoreNotMacOSContainer(physicalStore)
      }
      let initialMap = try disks.partitionMap(forWholeDisk: wholeDisk)
      let storeContent = try disks.partitionContent(of: physicalStore)
      switch try MacOSVMTransferPartitionPlanner.plan(
        physicalStore: physicalStore, map: initialMap, physicalStoreContent: storeContent)
      {
      case .reuseExisting(let existing):
        if let mount = try disks.mountPoint(of: existing.deviceIdentifier), !mount.isEmpty {
          switch disks.mountOwner(mount, of: existing.deviceIdentifier) {
          case .root:
            try disks.unmount(existing.deviceIdentifier, allowingForce: false)
          case .user:
            break
          case .unknown:
            throw MacOSVMTransferPartitionError.unmountFailed(
              "couldn’t tell who mounted \(existing.deviceIdentifier) at \(mount)")
          }
        }
        return MacOSVMTransferPartitionReply(
          deviceIdentifier: existing.deviceIdentifier,
          created: false
        )
      case .create(let command):
        try disks.addPartition(command)
        let updatedMap = try disks.partitionMap(forWholeDisk: wholeDisk)
        guard let created = try? updatedMap.existingTransferPartition(),
          MacOSVMTransferPartitionPlanner.isValidSliceIdentifier(created.deviceIdentifier),
          MacOSVMPartitionMap.wholeDisk(of: created.deviceIdentifier) == wholeDisk
        else {
          throw MacOSVMTransferPartitionError.partitionNotFoundAfterCreation
        }
        try Self.verifyCreated(
          created.deviceIdentifier, command: command, before: initialMap, after: updatedMap)
        if let mount = try disks.mountPoint(of: created.deviceIdentifier), !mount.isEmpty {
          try disks.unmount(created.deviceIdentifier, allowingForce: true)
        }
        return MacOSVMTransferPartitionReply(
          deviceIdentifier: created.deviceIdentifier,
          created: true
        )
      }
    }

    static func verifyCreated(
      _ identifier: String,
      command: MacOSVMTransferPartitionPlanner.CreateCommand,
      before: MacOSVMPartitionMap,
      after: MacOSVMPartitionMap
    ) throws {
      func mismatch(_ detail: String) -> MacOSVMTransferPartitionError {
        .createdPartitionMismatch("\(identifier): \(detail)")
      }
      guard !before.entries.contains(where: { $0.deviceIdentifier == identifier }) else {
        throw mismatch("it was already there")
      }
      guard let index = after.entries.firstIndex(where: { $0.deviceIdentifier == identifier })
      else {
        throw MacOSVMTransferPartitionError.partitionNotFoundAfterCreation
      }
      let entry = after.entries[index]
      guard entry.volumeName == MacOSVMTransferPartitionPlanner.volumeName else {
        throw mismatch("not named \(MacOSVMTransferPartitionPlanner.volumeName)")
      }
      guard entry.fileSystemType?.lowercased() == "exfat" else {
        throw mismatch("file system \(entry.fileSystemType ?? "unknown"), not exFAT")
      }
      guard MacOSVMTransferPartitionPlanner.allowedSizeMBRange.contains(command.sizeMB) else {
        throw MacOSVMTransferPartitionError.invalidSizeMB(command.sizeMB)
      }
      let requested = command.sizeMB * 1_000_000
      let slack = MacOSVMTransferPartitionPlanner.alignmentSlackBytes
      let smallest = max(
        requested - min(requested, slack), MacOSVMBudget.minimumTransferPartitionBytes)
      guard entry.sizeBytes >= smallest,
        entry.sizeBytes <= requested || entry.sizeBytes - requested <= slack
      else {
        throw mismatch("\(entry.sizeBytes) bytes for \(command.sizeMB)M")
      }
      guard index > 0,
        after.entries[index - 1].deviceIdentifier == command.precedingIdentifier,
        entry.offsetBytes >= after.entries[index - 1].endBytes,
        entry.offsetBytes - after.entries[index - 1].endBytes
          <= MacOSVMTransferPartitionPlanner.alignmentSlackBytes
      else {
        throw mismatch("not right after \(command.precedingIdentifier)")
      }
    }
  }

  struct DiskutilMacOSVMTransferOperator: MacOSVMTransferDiskOperating {
    static let perCallTimeout: Duration = .seconds(600)
    static let tookTooLong = MacOSVMTransferPartitionFailure(
      "Preparing VMXFER took too long. Try again; if it keeps happening, restart the Mac first.")

    private let commands: @Sendable ([String], Duration) throws -> Data
    private let now: @Sendable () -> ContinuousClock.Instant
    private var deadline: ContinuousClock.Instant?

    init() {
      self.init(timedCommands: Self.systemRun)
    }

    init(commands: @escaping @Sendable ([String]) throws -> Data) {
      self.init(timedCommands: { arguments, _ in try commands(arguments) })
    }

    init(
      timedCommands: @escaping @Sendable ([String], Duration) throws -> Data,
      now: @escaping @Sendable () -> ContinuousClock.Instant = { ContinuousClock.now },
      deadline: ContinuousClock.Instant? = nil
    ) {
      self.commands = timedCommands
      self.now = now
      self.deadline = deadline
    }

    func bounded(by overall: Duration) -> any MacOSVMTransferDiskOperating {
      var copy = self
      copy.deadline = now() + overall
      return copy
    }

    private func run(_ arguments: [String]) throws -> Data {
      var timeout = Self.perCallTimeout
      if let deadline {
        let left = deadline - now()
        guard left > .zero else { throw Self.tookTooLong }
        timeout = min(timeout, left)
      }
      return try commands(arguments, timeout)
    }

    func partitionMap(forWholeDisk wholeDisk: String) throws -> MacOSVMPartitionMap {
      guard MacOSVMTransferPartitionPlanner.isValidWholeDiskIdentifier(wholeDisk) else {
        throw MacOSVMTransferPartitionError.invalidPhysicalStore(wholeDisk)
      }
      let wholeInfo = try plist(["info", "-plist", wholeDisk])
      guard wholeInfo["Internal"] as? Bool == true,
        wholeInfo["WholeDisk"] as? Bool == true,
        wholeInfo["Content"] as? String == "GUID_partition_scheme"
      else {
        throw MacOSVMTransferPartitionError.nonInternalDisk(wholeDisk)
      }
      let list = try run(["list", "-plist", wholeDisk])
      let identifiers = try MacOSVMPartitionMap.partitionIdentifiers(list: list)
      var info = [String: Data]()
      for identifier in identifiers {
        guard MacOSVMTransferPartitionPlanner.isValidSliceIdentifier(identifier),
          MacOSVMPartitionMap.wholeDisk(of: identifier) == wholeDisk
        else {
          throw MacOSVMTransferPartitionError.invalidPrecedingIdentifier(identifier)
        }
        info[identifier] = try run(["info", "-plist", identifier])
      }
      return try MacOSVMPartitionMap.parse(list: list, info: info)
    }

    func runningMacOSPhysicalStores() throws -> [String] {
      let root = try plist(["info", "-plist", "/"])
      guard let stores = root["APFSPhysicalStores"] as? [[String: Any]] else {
        throw MacOSVMTransferPartitionError.diskutilFailed(
          "no APFS physical store for the running macOS")
      }
      return try stores.map { store in
        guard let identifier = store["APFSPhysicalStore"] as? String,
          MacOSVMTransferPartitionPlanner.isValidSliceIdentifier(identifier)
        else {
          throw MacOSVMTransferPartitionError.diskutilFailed(
            "unexpected APFS physical store for the running macOS")
        }
        return identifier
      }
    }

    func partitionContent(of identifier: String) throws -> String? {
      guard MacOSVMTransferPartitionPlanner.isValidSliceIdentifier(identifier) else {
        throw MacOSVMTransferPartitionError.invalidPhysicalStore(identifier)
      }
      return try plist(["info", "-plist", identifier])["Content"] as? String
    }

    func addPartition(_ command: MacOSVMTransferPartitionPlanner.CreateCommand) throws {
      let validated = try MacOSVMTransferPartitionPlanner.makeCreateCommand(
        wholeDisk: command.wholeDisk,
        precedingIdentifier: command.precedingIdentifier,
        sizeMB: command.sizeMB
      )
      _ = try run(validated.diskutilArguments)
    }

    func mountPoint(of identifier: String) throws -> String? {
      guard MacOSVMTransferPartitionPlanner.isValidSliceIdentifier(identifier) else {
        throw MacOSVMTransferPartitionError.invalidPrecedingIdentifier(identifier)
      }
      let info = try plist(["info", "-plist", identifier])
      guard let mount = info["MountPoint"] as? String, !mount.isEmpty else {
        return nil
      }
      return mount
    }

    func mountOwner(_ mountPoint: String, of identifier: String) -> MacOSVMTransferMountOwner {
      Self.mountOwner(mountPoint, device: identifier)
    }

    static func mountOwner(_ mountPoint: String, device identifier: String)
      -> MacOSVMTransferMountOwner
    {
      var info = statfs()
      guard statfs(mountPoint, &info) == 0 else { return .unknown }
      let mountedOn = withUnsafeBytes(of: info.f_mntonname) { bytes in
        String(decoding: bytes.prefix(while: { $0 != 0 }), as: UTF8.self)
      }
      let mountedFrom = withUnsafeBytes(of: info.f_mntfromname) { bytes in
        String(decoding: bytes.prefix(while: { $0 != 0 }), as: UTF8.self)
      }
      return mountOwner(
        mountPoint, device: identifier, mountedOn: mountedOn, mountedFrom: mountedFrom,
        owner: info.f_owner)
    }

    static func mountOwner(
      _ mountPoint: String, device identifier: String, mountedOn: String, mountedFrom: String,
      owner: uid_t
    ) -> MacOSVMTransferMountOwner {
      guard !identifier.isEmpty, mountedOn == mountPoint, mountedFrom == "/dev/\(identifier)"
      else { return .unknown }
      return owner == 0 ? .root : .user
    }

    func unmount(_ identifier: String, allowingForce: Bool) throws {
      guard MacOSVMTransferPartitionPlanner.isValidSliceIdentifier(identifier) else {
        throw MacOSVMTransferPartitionError.invalidPrecedingIdentifier(identifier)
      }
      do {
        _ = try run(["unmount", identifier])
      } catch {
        guard allowingForce else {
          throw MacOSVMTransferPartitionError.unmountFailed(error.localizedDescription)
        }
        do {
          _ = try run(["unmount", "force", identifier])
        } catch let forceError {
          if try mountPoint(of: identifier) == nil {
            return
          }
          throw MacOSVMTransferPartitionError.unmountFailed(forceError.localizedDescription)
        }
      }
      if let remaining = try mountPoint(of: identifier), !remaining.isEmpty {
        throw MacOSVMTransferPartitionError.unmountFailed(
          "\(identifier) remained mounted at \(remaining)")
      }
    }

    private func plist(_ arguments: [String]) throws -> [String: Any] {
      guard
        let value = try PropertyListSerialization.propertyList(
          from: run(arguments), format: nil) as? [String: Any]
      else {
        throw MacOSVMTransferPartitionError.diskutilFailed("unreadable diskutil plist output")
      }
      return value
    }

    private static func systemRun(_ arguments: [String], timeout: Duration) throws -> Data {
      let result = try MacOSVMCommand.run(
        "/usr/sbin/diskutil", arguments,
        environment: ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"],
        timeout: timeout)
      return try output(of: result, arguments)
    }

    static func output(of result: MacOSVMCommand.Result, _ arguments: [String]) throws -> Data {
      if result.succeeded { return result.output }
      let verb = arguments.first ?? ""
      if result.timedOut {
        throw MacOSVMTransferPartitionError.diskutilFailed(
          "diskutil \(verb) timed out; try again, and restart the Mac if it keeps happening")
      }
      if result.truncated {
        let limit = MacOSVMCommand.defaultOutputLimit / (1024 * 1024)
        throw MacOSVMTransferPartitionError.diskutilFailed(
          "diskutil \(verb) printed more than \(limit) MiB, so its output was cut short and "
            + "wasn’t used; eject disk images and external disks you don’t need, then try again")
      }
      throw MacOSVMTransferPartitionError.diskutilFailed(result.errorText)
    }
  }
#endif
