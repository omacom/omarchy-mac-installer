#if os(macOS)
  import Darwin
  import Foundation
  import OSLog
  import OmarchyInstallerSystem

  public enum InstallConfESPError: Error, Equatable, Sendable {
    case invalidStoreIdentifier
    case notFound
    case ambiguous
    case mountFailed
    case writeFailed
    case readbackMismatch
    case unmountFailed

    /// True after the atomic replacement has landed, even if a later step failed.
    var followedConfirmedWrite: Bool {
      switch self {
      case .readbackMismatch, .unmountFailed:
        return true
      case .invalidStoreIdentifier, .notFound, .ambiguous, .mountFailed, .writeFailed:
        return false
      }
    }
  }

  public enum InstallConfHandoff: Equatable, Sendable, Codable {
    case recorded
    /// The document was written, but a later readback or unmount was not confirmed.
    case unconfirmed(encrypt: Bool)
    case notRecorded

    private enum CodingKeys: String, CodingKey {
      case code
      case encrypt
    }

    private enum Code: Int, Codable {
      case recorded = 0
      case unconfirmed = 1
      case notRecorded = 2
    }

    public init(from decoder: Decoder) throws {
      let container = try decoder.container(keyedBy: CodingKeys.self)
      switch try container.decode(Code.self, forKey: .code) {
      case .recorded:
        self = .recorded
      case .unconfirmed:
        self = .unconfirmed(encrypt: try container.decode(Bool.self, forKey: .encrypt))
      case .notRecorded:
        self = .notRecorded
      }
    }

    public func encode(to encoder: Encoder) throws {
      var container = encoder.container(keyedBy: CodingKeys.self)
      switch self {
      case .recorded:
        try container.encode(Code.recorded, forKey: .code)
      case .unconfirmed(let encrypt):
        try container.encode(Code.unconfirmed, forKey: .code)
        try container.encode(encrypt, forKey: .encrypt)
      case .notRecorded:
        try container.encode(Code.notRecorded, forKey: .code)
      }
    }
  }

  public enum InstallConfRecordPolicy {
    /// Handover is written after a completed engine run that still needs Recovery.
    public static func shouldRecord(
      operation: EngineHandoffOperation,
      nextAction: InstallerNextAction
    ) -> Bool {
      switch operation {
      case .install, .retryRecoveryAuthorization:
        return nextAction == .enterRecovery
      }
    }
  }

  /// One GPT row considered when locating the ESP the engine just created.
  public struct InstallConfESPPartition: Equatable, Sendable {
    public let identifier: String
    public let storeIdentifier: String
    public let type: String
    public let name: String
    public let offsetBytes: UInt64
    public let lengthBytes: UInt64

    public init(
      identifier: String,
      storeIdentifier: String,
      type: String,
      name: String,
      offsetBytes: UInt64,
      lengthBytes: UInt64
    ) {
      self.identifier = identifier
      self.storeIdentifier = storeIdentifier
      self.type = type
      self.name = name
      self.offsetBytes = offsetBytes
      self.lengthBytes = lengthBytes
    }
  }

  public struct InstallConfESPIdentity: Equatable, Sendable {
    public let partitionIdentifier: String
    public let storeIdentifier: String

    public init(partitionIdentifier: String, storeIdentifier: String) {
      self.partitionIdentifier = partitionIdentifier
      self.storeIdentifier = storeIdentifier
    }
  }

  /// Picks the new Omarchy ESP from the engine plan's store and extent.
  ///
  /// The engine allocates `[offset, offset+length)` on `storeIdentifier` and
  /// creates the stub APFS, then `EFI - OMARC`, then the Linux boot and root
  /// partitions. Exactly one EFI volume named `EFI - OMARC` inside that extent
  /// is the handover target.
  public enum InstallConfESPLocator {
    public static let volumeName = "EFI - OMARC"
    private static let efiTypes: Set<String> = ["EFI", "EFI System Partition"]
    private static let storePattern = #"\Adisk[0-9]+\z"#
    private static let partitionPattern = #"\Adisk[0-9]+s[0-9]+\z"#

    public static func identify(
      storeIdentifier: String,
      offsetBytes: UInt64,
      lengthBytes: UInt64,
      partitions: [InstallConfESPPartition]
    ) throws -> InstallConfESPIdentity {
      guard storeIdentifier.range(of: storePattern, options: .regularExpression) != nil
      else {
        throw InstallConfESPError.invalidStoreIdentifier
      }
      guard lengthBytes > 0,
        offsetBytes.addingReportingOverflow(lengthBytes).overflow == false
      else {
        throw InstallConfESPError.notFound
      }
      let end = offsetBytes + lengthBytes
      let matches = partitions.filter { partition in
        let partitionEnd = partition.offsetBytes.addingReportingOverflow(partition.lengthBytes)
        return partition.storeIdentifier == storeIdentifier
          && Self.efiTypes.contains(partition.type)
          && partition.name == volumeName
          && partition.lengthBytes > 0
          && !partitionEnd.overflow
          && partition.offsetBytes >= offsetBytes
          && partition.offsetBytes < end
          && partitionEnd.partialValue <= end
          && partition.identifier.range(
            of: partitionPattern, options: .regularExpression) != nil
          && partition.identifier.hasPrefix(storeIdentifier)
      }
      guard matches.count == 1, let match = matches.first else {
        throw matches.isEmpty
          ? InstallConfESPError.notFound : InstallConfESPError.ambiguous
      }
      return InstallConfESPIdentity(
        partitionIdentifier: match.identifier,
        storeIdentifier: storeIdentifier
      )
    }
  }

  public protocol InstallConfESPHelping: Sendable {
    func write(
      _ conf: InstallConf,
      storeIdentifier: String,
      offsetBytes: UInt64,
      lengthBytes: UInt64
    ) async throws -> InstallConfHandoff
  }

  /// App-side recorder: any helper failure becomes the default-on summary,
  /// never an install failure.
  public struct InstallConfESPWriter: Sendable {
    private let helper: any InstallConfESPHelping

    public init(helper: any InstallConfESPHelping) {
      self.helper = helper
    }

    public func record(
      _ conf: InstallConf,
      storeIdentifier: String,
      offsetBytes: UInt64,
      lengthBytes: UInt64
    ) async -> InstallConfHandoff {
      do {
        return try await helper.write(
          conf,
          storeIdentifier: storeIdentifier,
          offsetBytes: offsetBytes,
          lengthBytes: lengthBytes
        )
      } catch let error as InstallConfESPError where error.followedConfirmedWrite {
        return .unconfirmed(encrypt: conf.encrypt)
      } catch {
        return .notRecorded
      }
    }
  }

  public struct AuthorizedInstallConfESPHelper: InstallConfESPHelping {
    public let submitter: AuthenticatedEngineXPCSubmitter
    public let authorization: MachineOwnerAuthorization

    public init(
      submitter: AuthenticatedEngineXPCSubmitter,
      authorization: MachineOwnerAuthorization
    ) {
      self.submitter = submitter
      self.authorization = authorization
    }

    public func write(
      _ conf: InstallConf,
      storeIdentifier: String,
      offsetBytes: UInt64,
      lengthBytes: UInt64
    ) async throws -> InstallConfHandoff {
      try await submitter.writeInstallConf(
        conf,
        storeIdentifier: storeIdentifier,
        offsetBytes: offsetBytes,
        lengthBytes: lengthBytes,
        authorization: authorization
      )
    }
  }

  protocol InstallConfESPDiskOperating: Sendable {
    func partitions(on storeIdentifier: String) throws -> [InstallConfESPPartition]
    /// Returns a verified mount-root descriptor, owned by the caller.
    func mount(_ identifier: String, at mountPoint: URL) throws -> Int32
    func unmount(_ identifier: String) throws
    func unmountAfterWrite(_ identifier: String) throws
  }

  extension InstallConfESPDiskOperating {
    func unmountAfterWrite(_ identifier: String) throws {
      try unmount(identifier)
    }
  }

  /// Reuse the identified ESP's verified mount, or mount it privately, then
  /// write and read back through pinned descriptors before unmounting.
  struct InstallConfESPMountWriter: @unchecked Sendable {
    private let disks: any InstallConfESPDiskOperating
    private let workingDirectory: URL
    private let fileManager: FileManager
    private let contentsOf: @Sendable (Int32) throws -> Data
    private let synchronizeDirectory: @Sendable (Int32) -> Void

    init(
      disks: any InstallConfESPDiskOperating,
      workingDirectory: URL,
      fileManager: FileManager = .default,
      contentsOf: @escaping @Sendable (Int32) throws -> Data = Self.defaultContentsOf,
      synchronizeDirectory: @escaping @Sendable (Int32) -> Void = Self.bestEffortDirectorySync
    ) {
      self.disks = disks
      self.workingDirectory = workingDirectory
      self.fileManager = fileManager
      self.contentsOf = contentsOf
      self.synchronizeDirectory = synchronizeDirectory
    }

    static func defaultContentsOf(_ descriptor: Int32) throws -> Data {
      try FileHandle(fileDescriptor: descriptor, closeOnDealloc: false).read(
        upToCount: TryExportStagingMarker.maximumBytes)
        ?? Data()
    }

    func write(
      _ conf: InstallConf,
      storeIdentifier: String,
      offsetBytes: UInt64,
      lengthBytes: UInt64
    ) throws {
      try write(
        .configuration(conf), storeIdentifier: storeIdentifier, offsetBytes: offsetBytes,
        lengthBytes: lengthBytes)
    }

    func write(
      _ marker: TryExportStagingMarker,
      storeIdentifier: String,
      offsetBytes: UInt64,
      lengthBytes: UInt64
    ) throws {
      try write(
        .migration(try marker.serializedData()), storeIdentifier: storeIdentifier,
        offsetBytes: offsetBytes, lengthBytes: lengthBytes)
    }

    private enum Document {
      case configuration(InstallConf)
      case migration(Data)

      var fileName: String {
        switch self {
        case .configuration: InstallConf.fileName
        case .migration: TryExportStagingMarker.fileName
        }
      }

      var data: Data {
        switch self {
        case .configuration(let conf): conf.serializedData
        case .migration(let data): data
        }
      }
    }

    private func write(
      _ document: Document,
      storeIdentifier: String,
      offsetBytes: UInt64,
      lengthBytes: UInt64
    ) throws {
      let identity = try InstallConfESPLocator.identify(
        storeIdentifier: storeIdentifier,
        offsetBytes: offsetBytes,
        lengthBytes: lengthBytes,
        partitions: try disks.partitions(on: storeIdentifier)
      )
      let mountPoint = workingDirectory.appendingPathComponent(
        "esp-handoff-\(UUID().uuidString.lowercased())",
        isDirectory: true
      )
      try fileManager.createDirectory(
        at: mountPoint,
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
      // Even a failed verification can leave a filesystem attached here.
      // Never recursively remove a mount's contents during cleanup.
      defer { _ = Darwin.rmdir(mountPoint.path) }
      let descriptor: Int32
      var mounted = false
      do {
        descriptor = try disks.mount(identity.partitionIdentifier, at: mountPoint)
        mounted = true
      } catch {
        throw InstallConfESPError.mountFailed
      }
      defer {
        if mounted {
          try? disks.unmount(identity.partitionIdentifier)
        }
      }
      // This closes every descriptor before diskutil unmount, including errors.
      try writeAndVerify(document, on: descriptor)
      // Hand off unmount responsibility to the explicit post-write unmount so
      // `defer` never runs a second unmount (or second Spotlight restart) on a
      // persistent failure, nor unmounts silently while `write()` throws
      // `.unmountFailed`.
      mounted = false
      do {
        try disks.unmountAfterWrite(identity.partitionIdentifier)
      } catch {
        throw InstallConfESPError.unmountFailed
      }
    }

    private func writeAndVerify(_ document: Document, on root: Int32) throws {
      try Self.writeAndVerify(
        document,
        onVerifiedMountDescriptor: root,
        closeDescriptor: true,
        contentsOf: contentsOf,
        synchronizeDirectory: synchronizeDirectory
      )
    }

    /// Descriptor-relative write, filesystem identity check (`st_dev`), atomic
    /// rename, directory `fsync`/`F_FULLFSYNC`, and readback + parse verification
    /// shared by both standalone handoff writes and in-session mounted-ESP writes.
    static func writeAndVerify(
      _ conf: InstallConf,
      onVerifiedMountDescriptor root: Int32,
      closeDescriptor: Bool = true,
      contentsOf: @Sendable (Int32) throws -> Data = Self.defaultContentsOf,
      synchronizeDirectory: @Sendable (Int32) -> Void = Self.bestEffortDirectorySync
    ) throws {
      try writeAndVerify(
        .configuration(conf), onVerifiedMountDescriptor: root, closeDescriptor: closeDescriptor,
        contentsOf: contentsOf, synchronizeDirectory: synchronizeDirectory)
    }

    private static func writeAndVerify(
      _ document: Document,
      onVerifiedMountDescriptor root: Int32,
      closeDescriptor: Bool,
      contentsOf: @Sendable (Int32) throws -> Data,
      synchronizeDirectory: @Sendable (Int32) -> Void
    ) throws {
      let data = document.data
      defer {
        if closeDescriptor {
          Darwin.close(root)
        }
      }
      var rootInfo = stat()
      guard fstat(root, &rootInfo) == 0 else { throw InstallConfESPError.writeFailed }
      let createdDirectory = mkdirat(root, InstallConf.directoryName, 0o755) == 0
      guard createdDirectory || errno == EEXIST else { throw InstallConfESPError.writeFailed }
      let directory = openat(
        root, InstallConf.directoryName, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      guard directory >= 0 else { throw InstallConfESPError.writeFailed }
      defer { Darwin.close(directory) }
      var directoryInfo = stat()
      guard fstat(directory, &directoryInfo) == 0, directoryInfo.st_dev == rootInfo.st_dev else {
        throw InstallConfESPError.writeFailed
      }
      let temporary = ".\(document.fileName).\(UUID().uuidString.lowercased()).tmp"
      let pending = openat(
        directory, temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o644)
      guard pending >= 0 else { throw InstallConfESPError.writeFailed }
      defer { _ = unlinkat(directory, temporary, 0) }
      let handle = FileHandle(fileDescriptor: pending, closeOnDealloc: true)
      defer { try? handle.close() }
      do {
        try handle.write(contentsOf: data)
        try handle.synchronize()
        try handle.close()
      } catch {
        throw InstallConfESPError.writeFailed
      }
      guard renameat(directory, temporary, directory, document.fileName) == 0 else {
        throw InstallConfESPError.writeFailed
      }
      // A busy volume may stay mounted. Flush the rename and any new parent
      // entry before readback, even when a later unmount cannot flush them.
      synchronizeDirectory(directory)
      if createdDirectory { synchronizeDirectory(root) }
      let readback = openat(
        directory, document.fileName, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
      guard readback >= 0 else { throw InstallConfESPError.readbackMismatch }
      defer { Darwin.close(readback) }
      var observedInfo = stat()
      guard fstat(readback, &observedInfo) == 0,
        (observedInfo.st_mode & S_IFMT) == S_IFREG,
        observedInfo.st_dev == rootInfo.st_dev,
        observedInfo.st_size == data.count
      else { throw InstallConfESPError.readbackMismatch }
      let observed: Data
      do {
        observed = try contentsOf(readback)
      } catch {
        throw InstallConfESPError.readbackMismatch
      }
      guard observed == data else { throw InstallConfESPError.readbackMismatch }
      if case .configuration(let conf) = document {
        guard let parsed = try? InstallConf.parse(observed), parsed == conf else {
          throw InstallConfESPError.readbackMismatch
        }
      }
    }

    static func bestEffortDirectorySync(_ descriptor: Int32) {
      // Some filesystem implementations do not support directory syncs.
      _ = fsync(descriptor)
      _ = fcntl(descriptor, F_FULLFSYNC)
    }
  }

  /// Errors surfaced by `InSessionInstallConfWriter`.
  public enum InSessionInstallConfError: Error, Equatable, Sendable {
    case notEligibleForOperation
    case targetMismatch
    case replayRejected
    case retryAuthorizationRequired
    case invalidPartitionIdentifier(String)
    case consumptionStoreFailed(String)
    case espError(InstallConfESPError)
  }

  /// Target binding tying an in-session `install.conf` write to the exact
  /// completed installation extent (`ClosedEngineHelperServer.swift:867-878`).
  public struct InSessionInstallConfTargetBinding: Codable, Equatable, Hashable, Sendable {
    public let storeIdentifier: String
    public let offsetBytes: UInt64
    public let lengthBytes: UInt64

    public init(storeIdentifier: String, offsetBytes: UInt64, lengthBytes: UInt64) {
      self.storeIdentifier = storeIdentifier
      self.offsetBytes = offsetBytes
      self.lengthBytes = lengthBytes
    }

    public var canonicalKey: String {
      "\(storeIdentifier):\(offsetBytes):\(lengthBytes)"
    }
  }

  /// Explicit authorization token required to perform a single
  /// `.retryRecoveryAuthorization` `install.conf` write transition.
  public struct InSessionInstallConfRetryAuthorization: Equatable, Sendable {
    public let binding: InSessionInstallConfTargetBinding
    public let authorizationID: UUID

    public init(binding: InSessionInstallConfTargetBinding, authorizationID: UUID = UUID()) {
      self.binding = binding
      self.authorizationID = authorizationID
    }
  }

  /// External consumption store preventing `install.conf` replay across writer
  /// instances, concurrent threads, and helper restarts via atomic pre-write
  /// reservation.
  public protocol InstallConfConsumptionStoring: Sendable {
    func isConsumed(key: String) throws -> Bool
    /// Atomically claims `key` BEFORE any ESP write begins. Returns `true`
    /// only if `key` was previously unconsumed and is now durably reserved;
    /// returns `false` if another attempt already claimed `key`.
    func tryReserve(key: String) throws -> Bool
    /// Releases a previously reserved `key` ONLY after a confirmed pre-rename
    /// failure where `omarchy/install.conf` was not modified on disk.
    func releaseReservation(key: String) throws
  }

  /// Process-wide in-memory consumption store shared across writer instances.
  public final class InMemoryInstallConfConsumptionStore:
    InstallConfConsumptionStoring, @unchecked Sendable
  {
    public static let shared = InMemoryInstallConfConsumptionStore()
    private let lock = NSLock()
    private var consumedKeys = Set<String>()

    public init() {}

    public func isConsumed(key: String) throws -> Bool {
      lock.withLock { consumedKeys.contains(key) }
    }

    public func tryReserve(key: String) throws -> Bool {
      lock.withLock { consumedKeys.insert(key).inserted }
    }

    public func releaseReservation(key: String) throws {
      lock.withLock { _ = consumedKeys.remove(key) }
    }
  }

  /// Durable file-backed consumption store serialized across threads and
  /// processes with `omarchy_installer_flock`, persisting reservations
  /// atomically with `fsync` and `O_NOFOLLOW` BEFORE `install.conf` is written.
  public final class DurableInstallConfConsumptionStore:
    InstallConfConsumptionStoring, @unchecked Sendable
  {
    private let lock = NSLock()
    private let fileURL: URL
    private let requiredOwner: uid_t?

    public init(fileURL: URL, requiredOwner: uid_t? = nil) {
      self.fileURL = fileURL
      self.requiredOwner = requiredOwner
    }

    public func isConsumed(key: String) throws -> Bool {
      try withCrossProcessLock {
        try loadKeys().contains(key)
      }
    }

    public func tryReserve(key: String) throws -> Bool {
      try withCrossProcessLock {
        var keys = try loadKeys()
        guard keys.insert(key).inserted else {
          return false
        }
        try saveKeys(keys)
        return true
      }
    }

    public func releaseReservation(key: String) throws {
      try withCrossProcessLock {
        var keys = try loadKeys()
        guard keys.remove(key) != nil else { return }
        try saveKeys(keys)
      }
    }

    private func withCrossProcessLock<T>(_ body: () throws -> T) throws -> T {
      try lock.withLock {
        let parentURL = fileURL.deletingLastPathComponent()
        let lockFileName = ".\(fileURL.lastPathComponent).lock"
        let parentFD = Darwin.open(
          parentURL.path,
          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
        )
        guard parentFD >= 0 else {
          throw InSessionInstallConfError.consumptionStoreFailed(
            "cannot open consumption store directory"
          )
        }
        defer { Darwin.close(parentFD) }

        var lockFD: Int32 = -1
        var lastErrno: Int32 = 0
        for _ in 0..<16 {
          let created = Darwin.openat(
            parentFD,
            lockFileName,
            O_CREAT | O_EXCL | O_RDWR | O_NOFOLLOW | O_CLOEXEC,
            mode_t(0o600)
          )
          if created >= 0 {
            lockFD = created
            break
          }
          lastErrno = errno
          if lastErrno == EEXIST {
            let opened = Darwin.openat(
              parentFD,
              lockFileName,
              O_RDWR | O_NOFOLLOW | O_CLOEXEC
            )
            if opened >= 0 {
              lockFD = opened
              break
            }
            lastErrno = errno
            if lastErrno == ENOENT || lastErrno == EINTR { continue }
            break
          }
          if lastErrno == EINTR { continue }
          break
        }
        guard lockFD >= 0 else {
          throw InSessionInstallConfError.consumptionStoreFailed(
            "cannot open consumption store lock (errno \(lastErrno))"
          )
        }
        defer {
          _ = omarchy_installer_flock(lockFD, LOCK_UN)
          Darwin.close(lockFD)
        }

        var lockStat = stat()
        guard fstat(lockFD, &lockStat) == 0,
          (lockStat.st_mode & S_IFMT) == S_IFREG,
          (lockStat.st_mode & 0o077) == 0,
          requiredOwner == nil || lockStat.st_uid == requiredOwner
        else {
          throw InSessionInstallConfError.consumptionStoreFailed(
            "unsafe consumption store lock file"
          )
        }

        while omarchy_installer_flock(lockFD, LOCK_EX) != 0 {
          if errno == EINTR { continue }
          throw InSessionInstallConfError.consumptionStoreFailed(
            "cannot acquire consumption store flock"
          )
        }
        return try body()
      }
    }

    private func saveKeys(_ keys: Set<String>) throws {
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.sortedKeys]
      let bytes = try encoder.encode(keys.sorted())
      try AtomicProtectedFileWriter.write(bytes, to: fileURL, mode: 0o600)
    }

    private func loadKeys() throws -> Set<String> {
      var status = stat()
      if lstat(fileURL.path, &status) != 0 {
        if errno == ENOENT { return [] }
        throw InSessionInstallConfError.consumptionStoreFailed("cannot inspect consumption store")
      }
      let data = try AtomicProtectedFileWriter.readRegularFile(
        at: fileURL,
        requiredOwner: requiredOwner,
        rejectGroupOrWorldWritable: true,
        maximumBytes: 1 << 20
      )
      guard let decoded = try? JSONDecoder().decode([String].self, from: data) else {
        throw InSessionInstallConfError.consumptionStoreFailed("corrupted consumption store")
      }
      return Set(decoded)
    }
  }

  /// Writes `omarchy/install.conf` (27-31 bytes) directly into an already-mounted
  /// ESP bound to an approved completed installation extent
  /// `(storeIdentifier, offsetBytes, lengthBytes)`, resolving the unique
  /// `EFI - OMARC` partition via `InstallConfESPLocator`, reusing
  /// `InstallConfESPMountWriter`'s descriptor-relative write + `st_dev` check +
  /// atomic rename + fsync + readback, enforcing shared/durable replay
  /// prevention, and keeping `.retryRecoveryAuthorization` as an explicit
  /// authorized transition.
  public final class InSessionInstallConfWriter: @unchecked Sendable {
    private let lock = NSLock()
    public let approvedTarget: InSessionInstallConfTargetBinding
    private let partitionsProvider: @Sendable (String) throws -> [InstallConfESPPartition]
    private let consumptionStore: any InstallConfConsumptionStoring
    private let openMount: @Sendable (String, URL) throws -> Int32
    private let contentsOf: @Sendable (Int32) throws -> Data
    private let synchronizeDirectory: @Sendable (Int32) -> Void

    public init(
      approvedTarget: InSessionInstallConfTargetBinding,
      partitionsProvider: (@Sendable (String) throws -> [InstallConfESPPartition])? = nil,
      consumptionStore: any InstallConfConsumptionStoring =
        InMemoryInstallConfConsumptionStore.shared,
      openMount: (@Sendable (String, URL) throws -> Int32)? = nil,
      contentsOf: (@Sendable (Int32) throws -> Data)? = nil,
      synchronizeDirectory: (@Sendable (Int32) -> Void)? = nil
    ) {
      self.approvedTarget = approvedTarget
      self.partitionsProvider =
        partitionsProvider ?? { try DiskutilInstallConfESPOperator().partitions(on: $0) }
      self.consumptionStore = consumptionStore
      self.openMount = openMount ?? DiskutilInstallConfESPOperator.openVerifiedMount
      self.contentsOf = contentsOf ?? InstallConfESPMountWriter.defaultContentsOf
      self.synchronizeDirectory =
        synchronizeDirectory ?? InstallConfESPMountWriter.bestEffortDirectorySync
    }

    /// Writes `conf` onto the verified mounted ESP bound to `approvedTarget`
    /// and returns `.recorded` or `.unconfirmed(encrypt:)` (when the atomic
    /// rename landed but readback could not be confirmed).
    public func write(
      _ conf: InstallConf,
      storeIdentifier: String,
      offsetBytes: UInt64,
      lengthBytes: UInt64,
      mountedAt mountPoint: URL,
      operation: EngineHandoffOperation = .install,
      nextAction: InstallerNextAction = .enterRecovery,
      retryAuthorization: InSessionInstallConfRetryAuthorization? = nil
    ) throws -> InstallConfHandoff {
      guard InstallConfRecordPolicy.shouldRecord(operation: operation, nextAction: nextAction)
      else {
        throw InSessionInstallConfError.notEligibleForOperation
      }
      let requested = InSessionInstallConfTargetBinding(
        storeIdentifier: storeIdentifier,
        offsetBytes: offsetBytes,
        lengthBytes: lengthBytes
      )
      guard requested == approvedTarget else {
        throw InSessionInstallConfError.targetMismatch
      }

      let consumptionKey: String
      switch operation {
      case .install:
        consumptionKey = approvedTarget.canonicalKey
      case .retryRecoveryAuthorization:
        guard let retryAuthorization, retryAuthorization.binding == approvedTarget else {
          throw InSessionInstallConfError.retryAuthorizationRequired
        }
        consumptionKey =
          "\(approvedTarget.canonicalKey):retry:\(retryAuthorization.authorizationID.uuidString)"
      }

      return try lock.withLock {
        // Resolve the authoritative EFI - OMARC partition inside the approved extent.
        let identity: InstallConfESPIdentity
        do {
          let partitions = try partitionsProvider(approvedTarget.storeIdentifier)
          identity = try InstallConfESPLocator.identify(
            storeIdentifier: approvedTarget.storeIdentifier,
            offsetBytes: approvedTarget.offsetBytes,
            lengthBytes: approvedTarget.lengthBytes,
            partitions: partitions
          )
        } catch let error as InstallConfESPError {
          throw InSessionInstallConfError.espError(error)
        } catch {
          throw InSessionInstallConfError.espError(.notFound)
        }

        let descriptor: Int32
        do {
          descriptor = try openMount(identity.partitionIdentifier, mountPoint)
        } catch let error as InstallConfESPError {
          throw InSessionInstallConfError.espError(error)
        } catch {
          throw InSessionInstallConfError.espError(.mountFailed)
        }

        // Atomically reserve consumption cross-process BEFORE mutating the ESP,
        // so concurrent writers cannot race and a confirmed ESP write can never
        // be downgraded to .notRecorded or left unconsumed.
        let reserved: Bool
        do {
          reserved = try consumptionStore.tryReserve(key: consumptionKey)
        } catch {
          Darwin.close(descriptor)
          throw InSessionInstallConfError.consumptionStoreFailed(String(describing: error))
        }
        guard reserved else {
          Darwin.close(descriptor)
          throw InSessionInstallConfError.replayRejected
        }

        do {
          try InstallConfESPMountWriter.writeAndVerify(
            conf,
            onVerifiedMountDescriptor: descriptor,
            closeDescriptor: true,
            contentsOf: contentsOf,
            synchronizeDirectory: synchronizeDirectory
          )
          return .recorded
        } catch let error as InstallConfESPError {
          if error.followedConfirmedWrite {
            return .unconfirmed(encrypt: conf.encrypt)
          }
          // Confirmed pre-rename failure: release the reservation cleanly.
          try? consumptionStore.releaseReservation(key: consumptionKey)
          throw InSessionInstallConfError.espError(error)
        }
      }
    }

    /// Non-throwing handoff helper matching `InstallConfESPWriter.record`:
    /// converts pre-write failures to `.notRecorded` while preserving
    /// `.unconfirmed(encrypt:)` and shared/durable replay protection.
    public func record(
      _ conf: InstallConf,
      storeIdentifier: String,
      offsetBytes: UInt64,
      lengthBytes: UInt64,
      mountedAt mountPoint: URL,
      operation: EngineHandoffOperation = .install,
      nextAction: InstallerNextAction = .enterRecovery,
      retryAuthorization: InSessionInstallConfRetryAuthorization? = nil
    ) -> InstallConfHandoff {
      do {
        return try write(
          conf,
          storeIdentifier: storeIdentifier,
          offsetBytes: offsetBytes,
          lengthBytes: lengthBytes,
          mountedAt: mountPoint,
          operation: operation,
          nextAction: nextAction,
          retryAuthorization: retryAuthorization
        )
      } catch {
        return .notRecorded
      }
    }
  }

  enum DiskutilCommandError: Error, Equatable, Sendable {
    case nonZeroExit(status: Int32, stdout: String, stderr: String)
  }

  struct DiskutilInstallConfESPOperator: InstallConfESPDiskOperating {
    private static let logger = Logger(
      subsystem: InstallerProductIdentity.appIdentifier, category: "esp-handoff")
    static let diskutilTimeout: TimeInterval = 30
    static let spotlightRestartTimeout: TimeInterval = 10
    static let defaultRetryDelays: [TimeInterval] = [0.25, 0.5, 1.0]

    var commands: @Sendable ([String]) throws -> Data = Self.systemRun
    var openMount: @Sendable (String, URL) throws -> Int32 = Self.openVerifiedMount
    var restartSpotlightServer: (@Sendable () -> Bool)? = nil
    var retryDelays: [TimeInterval] = Self.defaultRetryDelays
    var sleep: @Sendable (TimeInterval) -> Void = Thread.sleep(forTimeInterval:)
    var log: @Sendable (String) -> Void = Self.defaultLog

    func partitions(on storeIdentifier: String) throws -> [InstallConfESPPartition] {
      let listing = try plist(["list", "-plist", storeIdentifier])
      guard let disks = listing["AllDisksAndPartitions"] as? [[String: Any]],
        let entry = disks.first(where: {
          $0["DeviceIdentifier"] as? String == storeIdentifier
        }),
        let records = entry["Partitions"] as? [[String: Any]]
      else {
        throw InstallConfESPError.notFound
      }
      return try records.compactMap { item -> InstallConfESPPartition? in
        guard let identifier = item["DeviceIdentifier"] as? String else {
          return nil
        }
        let info = try plist(["info", "-plist", identifier])
        guard info["ParentWholeDisk"] as? String == storeIdentifier else {
          return nil
        }
        let offset = (info["PartitionMapPartitionOffset"] as? NSNumber)?.uint64Value ?? 0
        let size = (info["Size"] as? NSNumber)?.uint64Value ?? 0
        return InstallConfESPPartition(
          identifier: identifier,
          storeIdentifier: storeIdentifier,
          type: info["Content"] as? String ?? "",
          name: info["VolumeName"] as? String ?? "",
          offsetBytes: offset,
          lengthBytes: size
        )
      }
    }

    func mount(_ identifier: String, at mountPoint: URL) throws -> Int32 {
      let before = try plist(["info", "-plist", identifier])
      guard before["DeviceIdentifier"] as? String == identifier else {
        throw InstallConfESPError.mountFailed
      }
      // Spotlight can keep the engine's existing mount busy. Save the choice
      // there first, after proving the opened directory belongs to this ESP.
      if let existing = before["MountPoint"] as? String, !existing.isEmpty {
        guard before["WritableVolume"] as? Bool == true else {
          throw InstallConfESPError.mountFailed
        }
        return try openMount(identifier, URL(fileURLWithPath: existing, isDirectory: true))
      }
      do {
        _ = try run(["mount", "-mountPoint", mountPoint.path, identifier])
        let mounted = try plist(["info", "-plist", identifier])
        guard mounted["DeviceIdentifier"] as? String == identifier,
          mounted["WritableVolume"] as? Bool == true,
          let actual = mounted["MountPoint"] as? String,
          URL(fileURLWithPath: actual).resolvingSymlinksInPath().standardizedFileURL.path
            == mountPoint.resolvingSymlinksInPath().standardizedFileURL.path
        else { throw InstallConfESPError.mountFailed }
        return try openMount(identifier, mountPoint)
      } catch {
        try? unmount(identifier)
        throw InstallConfESPError.mountFailed
      }
    }

    static func openVerifiedMount(_ identifier: String, at mountPoint: URL) throws -> Int32 {
      guard let resolved = realpath(mountPoint.path, nil) else {
        throw InstallConfESPError.mountFailed
      }
      let path = String(cString: resolved)
      free(resolved)
      let descriptor = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      guard descriptor >= 0 else { throw InstallConfESPError.mountFailed }
      var filesystem = statfs()
      var opened = stat()
      var named = stat()
      func text<T>(_ value: inout T) -> String {
        withUnsafeBytes(of: &value) { bytes in
          String(decoding: bytes.prefix { $0 != 0 }, as: UTF8.self)
        }
      }
      guard fstatfs(descriptor, &filesystem) == 0, fstat(descriptor, &opened) == 0,
        text(&filesystem.f_mntfromname) == "/dev/\(identifier)",
        text(&filesystem.f_mntonname) == path,
        filesystem.f_flags & UInt32(MNT_RDONLY) == 0,
        lstat(path, &named) == 0, named.st_dev == opened.st_dev, named.st_ino == opened.st_ino
      else {
        Darwin.close(descriptor)
        throw InstallConfESPError.mountFailed
      }
      return descriptor
    }

    /// Plain normal unmount used for mount-failure and write-error cleanups.
    /// Never restarts Spotlight.
    func unmount(_ identifier: String) throws {
      do {
        _ = try run(["unmount", identifier])
      } catch let error as InstallConfESPError {
        throw error
      } catch {
        throw InstallConfESPError.unmountFailed
      }
    }

    /// Normal post-write unmount, with one Spotlight restart and bounded
    /// settle/retry waits only when `diskutil unmount` reports a busy refusal.
    ///
    /// On macOS 27 the Spotlight server that watched the engine create and
    /// remount the new EFI can keep descriptors on its root after approving
    /// the unmount and closing its index, so the kernel refuses every normal
    /// unmount. A restarted server releases the volume when asked. Retries use
    /// the same normal unmount; nothing is forced.
    func unmountAfterWrite(_ identifier: String) throws {
      do {
        _ = try run(["unmount", identifier])
        return
      } catch {
        guard Self.isBusyUnmountError(error) else {
          throw InstallConfESPError.unmountFailed
        }
      }
      let restarted = restartSpotlightServer?() ?? Self.restartSystemSpotlightServer(log: log)
      guard restarted else {
        throw InstallConfESPError.unmountFailed
      }
      for delay in retryDelays {
        if delay > 0 {
          sleep(delay)
        }
        do {
          _ = try run(["unmount", identifier])
          return
        } catch {
          guard Self.isBusyUnmountError(error) else {
            throw InstallConfESPError.unmountFailed
          }
        }
      }
      throw InstallConfESPError.unmountFailed
    }

    private static let spotlightDaemonNames: Set<String> = [
      "mds",
      "mds_stores",
      "mdsync",
      "mdworker",
      "mdworker_shared",
    ]
    private static let kernelDissenterNames: Set<String> = [
      "kernel",
      "kernel_task",
    ]
    private static let indeterminateDissenterNames: Set<String> = [
      "indeterminate",
      "unknown",
    ]

    static func isBusyUnmountError(_ error: Error) -> Bool {
      switch error {
      case DiskutilCommandError.nonZeroExit(_, let stdout, let stderr):
        return isBusyUnmountDiagnostic(stderr: stderr, stdout: stdout)
      default:
        return false
      }
    }

    static func isBusyUnmountDiagnostic(stderr: String, stdout: String = "") -> Bool {
      let combined = "\(stderr)\n\(stdout)".lowercased()
      guard !combined.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
        return false
      }
      if combined.contains("already unmounted")
        || combined.contains("not mounted")
        || combined.contains("unable to find disk")
        || combined.contains("permission denied")
        || combined.contains("operation not permitted")
        || combined.contains("input/output error")
        || combined.range(
          of: #"\bkdareturn(?!busy\b)[a-z]+\b"#, options: .regularExpression) != nil
        || combined.range(
          of: #"\b0xf8da(?!0002\b)[0-9a-f]{4}\b"#, options: .regularExpression) != nil
      {
        return false
      }
      if hasNonSpotlightNamedDissenter(in: combined) {
        return false
      }
      if combined.contains("resource busy")
        || combined.contains("device busy")
        || combined.contains("kdareturnbusy")
        || combined.range(of: #"\bebusy\b"#, options: .regularExpression) != nil
        || combined.range(of: #"\bin use\b"#, options: .regularExpression) != nil
        || combined.range(of: #"\b0xf8da0002\b"#, options: .regularExpression) != nil
        || combined.range(
          of: #"\bfailed[ \t]+to[ \t]+unmount:[ \t]*dissented[ \t]+by[ \t]+pid[ \t]+[0-9]+\b"#,
          options: .regularExpression) != nil
        || combined.range(
          of:
            #"\b(?:status|error|code)\b[ \t]*(?::|=|\bis\b)?[ \t]*0x0*(?:10|c010)\b"#,
          options: .regularExpression) != nil
        || combined.range(
          of:
            #"(?:\bdissenter[ \t]+(?:code|status)\b|\b(?:status|error|code)\b)[ \t]*(?::|=|\bis\b)?[ \t]*49168\b"#,
          options: .regularExpression) != nil
      {
        return true
      }
      return false
    }

    private static func hasNonSpotlightNamedDissenter(in lowercasedCombined: String) -> Bool {
      guard
        let regex = try? NSRegularExpression(
          pattern: #"\bdissented[ \t]+by[ \t]+pid[ \t]+([0-9]+)[ \t]*\(([^\r\n]+)"#
        )
      else {
        return false
      }
      let range = NSRange(lowercasedCombined.startIndex..., in: lowercasedCombined)
      for match in regex.matches(in: lowercasedCombined, range: range) {
        guard let pidRange = Range(match.range(at: 1), in: lowercasedCombined),
          let nameRange = Range(match.range(at: 2), in: lowercasedCombined)
        else {
          continue
        }
        let pid = Int(lowercasedCombined[pidRange])
        var rawName = lowercasedCombined[nameRange].trimmingCharacters(in: .whitespacesAndNewlines)
        if rawName.hasSuffix(")") {
          rawName.removeLast()
          rawName = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if !isSpotlightOrKernelDissenter(pid: pid, nameOrPath: rawName) {
          return true
        }
      }
      return false
    }

    private static func isSpotlightOrKernelDissenter(pid: Int?, nameOrPath: String) -> Bool {
      guard !nameOrPath.isEmpty else {
        return true
      }
      if !nameOrPath.contains("/") {
        if spotlightDaemonNames.contains(nameOrPath)
          || indeterminateDissenterNames.contains(nameOrPath)
        {
          return true
        }
        return pid == 0 && kernelDissenterNames.contains(nameOrPath)
      }
      let components = nameOrPath.split(separator: "/").map(String.init)
      guard let basename = components.last,
        spotlightDaemonNames.contains(basename),
        nameOrPath.hasPrefix("/system/library/frameworks/coreservices.framework/"),
        nameOrPath.contains("/metadata.framework/"),
        !components.contains("..")
      else {
        return false
      }
      return true
    }

    /// Restarts Spotlight's server once under a bounded timeout and logs any
    /// launch error, timeout, or non-zero exit (such as a SIP refusal).
    /// launchd starts the server again at once; its indexes are kept.
    static func restartSystemSpotlightServer(
      runProcess: @Sendable (String, [String], TimeInterval?) throws -> BoundedProcessResult = {
        try BoundedProcessRunner.runCapturingResult(
          executable: $0, arguments: $1, timeout: $2, outputLimit: 16_384, errorLimit: 16_384)
      },
      log: @Sendable (String) -> Void = Self.defaultLog
    ) -> Bool {
      do {
        let result = try runProcess(
          "/bin/launchctl",
          ["kickstart", "-k", "system/com.apple.metadata.mds"],
          spotlightRestartTimeout
        )
        guard result.exitedNormally, result.terminationStatus == 0 else {
          let detail = result.stderrLastLine ?? result.stderrText
          let suffix = detail.isEmpty ? "" : ": \(detail.prefix(300))"
          let reason =
            result.exitedNormally
            ? "exit status \(result.terminationStatus)"
            : "signal \(result.terminationStatus)"
          log("Spotlight restart failed (\(reason))\(suffix)")
          return false
        }
        return true
      } catch BoundedProcessError.timedOut(let seconds) {
        log("Spotlight restart timed out after \(Int(seconds))s")
        return false
      } catch {
        log("Spotlight restart could not start: \(error)")
        return false
      }
    }

    private static func defaultLog(_ message: String) {
      logger.warning("\(message, privacy: .public)")
    }

    private func plist(_ arguments: [String]) throws -> [String: Any] {
      let data: Data
      do {
        data = try run(arguments)
      } catch let error as InstallConfESPError {
        throw error
      } catch {
        throw InstallConfESPError.mountFailed
      }
      guard
        let value = try PropertyListSerialization.propertyList(from: data, format: nil)
          as? [String: Any]
      else {
        throw InstallConfESPError.notFound
      }
      return value
    }

    private func run(_ arguments: [String]) throws -> Data {
      try commands(arguments)
    }

    private static func systemRun(_ arguments: [String]) throws -> Data {
      let result = try BoundedProcessRunner.runCapturingResult(
        executable: "/usr/sbin/diskutil",
        arguments: arguments,
        timeout: diskutilTimeout,
        drainStderrOnSuccess: false
      )
      guard result.exitedNormally, result.terminationStatus == 0 else {
        throw DiskutilCommandError.nonZeroExit(
          status: result.terminationStatus,
          stdout: String(result.stdoutText.prefix(1024)),
          stderr: String(result.stderrText.prefix(1024))
        )
      }
      guard !result.outputTruncated else {
        throw BoundedProcessError.outputTruncated
      }
      return result.stdout
    }
  }
#endif
