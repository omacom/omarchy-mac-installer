import Foundation
import IOKit.pwr_mgt
import OmarchyAppleInstallerTrustCore
import OmarchyInstallerUXCore
import OmarchyMacOSVM
import os

enum MacOSVMStepRunner {
  struct Failure: Error, LocalizedError {
    let message: String
    var errorDescription: String? { message }
  }

  static let diskutil = "/usr/sbin/diskutil"
  static let hardwareModelDefaultsKey = "MacOSVMHardwareModel"

  private static let logger = Logger(
    subsystem: InstallerProductIdentity.appIdentifier, category: "macos-vm")

  private static let hostFactsLock = NSLock()

  static func hostFacts(
    physicalStore: String, macOSFreeBytes: UInt64,
    hardwareModel: MacOSVMHardwareModel = Self.hardwareModel,
    readPartitionMap: (String) throws -> MacOSVMPartitionMap = {
      try partitionMap(physicalStore: $0)
    },
    readMountPoint: (String) throws -> URL? = { try readMountPoint(of: $0) },
    makePrivateMountPoint: () throws -> URL = { try Self.makePrivateMountPoint() },
    mountReadOnly: (_ identifier: String, _ mountPoint: URL) throws -> Void = {
      identifier, mountPoint in
      _ = try run(diskutil, ["mount", "readOnly", "-mountPoint", mountPoint.path, identifier])
    },
    unmount: (_ mountPoint: URL) throws -> Void = { _ = try run(diskutil, ["unmount", $0.path]) },
    removeMountPoint: (URL) -> Void = { _ = rmdir($0.path) },
    freeBytes: (URL) -> UInt64? = { Self.availableBytes(at: $0, nearestExistingAncestor: false) },
    workDirectory: () throws -> URL = { try Self.workDirectoryURL() }
  ) -> MacOSVMHostFacts? {
    hostFactsLock.lock()
    defer { hostFactsLock.unlock() }
    let partition: MacOSVMPartition?
    do {
      partition = try readPartitionMap(physicalStore).existingTransferPartition()
    } catch {
      return nil
    }
    var staged = false
    var hasIncompatible = false
    var hasPackedArchive = false
    var availableBytes: UInt64?
    if let partition,
      case .success(let mounted) = Result(catching: {
        try readMountPoint(partition.deviceIdentifier)
      })
    {
      let identifier = partition.deviceIdentifier
      var mount = mounted
      var isOwnMount = false
      var privateMountPoint: URL?
      if mount == nil, let directory = try? makePrivateMountPoint() {
        privateMountPoint = directory
        if (try? mountReadOnly(identifier, directory)) != nil,
          let observed = try? readMountPoint(identifier), Self.isSameMountPoint(observed, directory)
        {
          isOwnMount = true
          mount = directory
        }
      }
      defer {
        if let privateMountPoint {
          unmountOwnReadOnlyMount(
            identifier, at: privateMountPoint, isOwn: isOwnMount,
            readMountPoint: readMountPoint, unmount: unmount, removeMountPoint: removeMountPoint)
        }
      }
      if let mount {
        staged = MacOSVMTransfer.isStaged(at: mount, hardwareModel: hardwareModel)
        do {
          hasIncompatible =
            try !staged
            && MacOSVMTransfer.hasIncompatibleStagedFiles(at: mount, hardwareModel: hardwareModel)
          hasPackedArchive = try MacOSVMTransfer.hasResumablePackedArchive(
            at: mount, hardwareModel: hardwareModel)
          if let free = freeBytes(mount) {
            let reclaimable =
              try staged
              ? 0 : MacOSVMTransfer.reclaimableBytes(at: mount, hardwareModel: hardwareModel)
            let (sum, overflow) = free.addingReportingOverflow(reclaimable)
            availableBytes = overflow ? nil : sum
          }
        } catch {
          return nil
        }
        guard let after = try? readMountPoint(identifier), Self.isSameMountPoint(after, mount)
        else { return nil }
      }
    }
    let work = (try? workDirectory()).map { MacOSVMWorkLayout(workDirectory: $0) }
    return MacOSVMHostFacts(
      transferPartition: partition, transferAlreadyStaged: staged, macOSFreeBytes: macOSFreeBytes,
      downloadedBytes: work?.downloadedBytes() ?? 0, restoredBytes: work?.restoredBytes() ?? 0,
      transferHasIncompatibleRestore: hasIncompatible, transferAvailableBytes: availableBytes,
      transferHasPackedArchive: hasPackedArchive)
  }

  static func unmountOwnReadOnlyMount(
    _ identifier: String, at directory: URL, isOwn: Bool,
    readMountPoint: (String) throws -> URL?, unmount: (_ mountPoint: URL) throws -> Void,
    removeMountPoint: (URL) -> Void
  ) {
    if isOwn {
      guard let current = try? readMountPoint(identifier), isSameMountPoint(current, directory)
      else {
        logger.error(
          "VMXFER (\(identifier, privacy: .public)) is no longer mounted where the plan review mounted it; leaving it alone"
        )
        removeMountPoint(directory)
        return
      }
      do {
        try unmount(directory)
      } catch {
        logger.error(
          "VMXFER (\(identifier, privacy: .public)) stays mounted read-only after the plan review: \(error.localizedDescription, privacy: .private)"
        )
        return
      }
    }
    removeMountPoint(directory)
  }

  static func makePrivateMountPoint(
    in parent: URL = FileManager.default.temporaryDirectory
  ) throws -> URL {
    var template = Array(
      parent.appendingPathComponent("omarchy-vmxfer-review.XXXXXX").path.utf8CString)
    let made = template.withUnsafeMutableBufferPointer { buffer in
      mkdtemp(buffer.baseAddress).map { String(cString: $0) }
    }
    guard let path = made else {
      throw Failure(message: "Couldn’t make a mount point for VMXFER: errno \(errno)")
    }
    guard let resolved = realpath(path, nil) else {
      let error = errno
      _ = rmdir(path)
      throw Failure(message: "Couldn’t resolve the mount point for VMXFER: errno \(error)")
    }
    defer { free(resolved) }
    return URL(fileURLWithPath: String(cString: resolved), isDirectory: true)
  }

  static func isSameMountPoint(_ lhs: URL, _ rhs: URL) -> Bool {
    lhs.standardizedFileURL.path == rhs.standardizedFileURL.path
  }

  struct VolumeCapacity: Equatable, Sendable {
    var importantUsage: Int64?
    var available: Int?
  }

  static func availableBytes(
    at url: URL, nearestExistingAncestor: Bool = true,
    exists: (URL) -> Bool = { FileManager.default.fileExists(atPath: $0.path) },
    capacity: (URL) -> VolumeCapacity? = { url in
      (try? url.resourceValues(forKeys: [
        .volumeAvailableCapacityForImportantUsageKey, .volumeAvailableCapacityKey,
      ])).map {
        VolumeCapacity(
          importantUsage: $0.volumeAvailableCapacityForImportantUsage,
          available: $0.volumeAvailableCapacity)
      }
    },
    statfsFree: (URL) -> UInt64? = { url in
      var stats = statfs()
      guard statfs(url.path, &stats) == 0 else { return nil }
      return UInt64(stats.f_bavail) * UInt64(stats.f_bsize)
    }
  ) -> UInt64? {
    var target = url.standardizedFileURL
    if !nearestExistingAncestor, !exists(target) { return nil }
    while !exists(target), target.path != "/" {
      target = target.deletingLastPathComponent()
    }
    let values = capacity(target)
    if let important = values?.importantUsage, important > 0 {
      return UInt64(important)
    }
    if let available = values?.available, available > 0 {
      return UInt64(available)
    }
    if let free = statfsFree(target) {
      return free
    }
    if let available = values?.available, available >= 0 {
      return UInt64(available)
    }
    return nil
  }

  static func partitionMap(physicalStore: String) throws -> MacOSVMPartitionMap {
    guard let disk = MacOSVMPartitionMap.wholeDisk(of: physicalStore) else {
      throw Failure(message: "Couldn’t tell which disk macOS is on (\(physicalStore))")
    }
    let list = try run(diskutil, ["list", "-plist", disk])
    var info = [String: Data]()
    for identifier in try MacOSVMPartitionMap.partitionIdentifiers(list: list) {
      info[identifier] = try run(diskutil, ["info", "-plist", identifier])
    }
    return try MacOSVMPartitionMap.parse(list: list, info: info)
  }

  static func mountPoint(of identifier: String) -> URL? {
    (try? readMountPoint(of: identifier)) ?? nil
  }

  static func readMountPoint(of identifier: String) throws -> URL? {
    try mountPoint(fromInfo: run(diskutil, ["info", "-plist", identifier]))
  }

  static func mountPoint(fromInfo data: Data) throws -> URL? {
    guard
      let root = try PropertyListSerialization.propertyList(from: data, format: nil)
        as? [String: Any]
    else {
      throw Failure(message: "diskutil info gave no description of the volume")
    }
    guard let mount = root["MountPoint"] as? String, !mount.isEmpty else { return nil }
    return URL(fileURLWithPath: mount, isDirectory: true)
  }

  static func download(progress: @escaping @Sendable (MacOSVMProgress) -> Void) async throws {
    try await runHelper(
      arguments: downloadArguments(workDirectory: workDirectory(), hardwareModel: hardwareModel),
      progress: progress)
  }

  static func downloadArguments(workDirectory: URL, hardwareModel: MacOSVMHardwareModel)
    -> [String]
  {
    [
      "download", "--work", workDirectory.path, "--follow-parent",
      "--hardware-model", hardwareModel.rawValue,
    ]
  }

  static func prepareTransfer(
    physicalStore: String,
    ensureTransferPartition: @escaping @Sendable (String) async throws -> String
  ) async throws {
    _ = try await transferDirectory(
      physicalStore: physicalStore,
      ensureTransferPartition: ensureTransferPartition)
  }

  static func runHelperArguments(
    workDirectory: URL, transferDirectory: URL, hardwareModel: MacOSVMHardwareModel
  ) -> [String] {
    [
      "run", "--work", workDirectory.path, "--transfer", transferDirectory.path, "--follow-parent",
      "--hardware-model", hardwareModel.rawValue, "--replace-incompatible",
    ]
  }

  static func run(
    physicalStore: String,
    ensureTransferPartition: @escaping @Sendable (String) async throws -> String,
    progress: @escaping @Sendable (MacOSVMProgress) -> Void
  ) async throws {
    let model = hardwareModel
    try await run(
      hardwareModel: model,
      transferDirectory: {
        try await transferDirectory(
          physicalStore: physicalStore, ensureTransferPartition: ensureTransferPartition)
      },
      workDirectory: { create in try create ? workDirectory() : workDirectoryURL() },
      runHelper: { try await runHelper(arguments: $0, progress: progress) },
      progress: progress)
  }

  static func run(
    hardwareModel: MacOSVMHardwareModel,
    transferDirectory: () async throws -> URL,
    workDirectory: (_ create: Bool) throws -> URL,
    runHelper: ([String]) async throws -> Void,
    progress: @escaping @Sendable (MacOSVMProgress) -> Void
  ) async throws {
    progress(MacOSVMProgress(stage: .preparingDisk))
    let transfer = try await transferDirectory()
    if MacOSVMTransfer.isStaged(at: transfer, hardwareModel: hardwareModel) {
      if let work = try? workDirectory(false) {
        reclaimWork(in: work, progress: progress)
      }
      progress(MacOSVMProgress(stage: .done, detail: "already on VMXFER"))
      return
    }
    try await runHelper(
      runHelperArguments(
        workDirectory: workDirectory(true), transferDirectory: transfer,
        hardwareModel: hardwareModel))
  }

  static func reclaimWork(
    in work: URL, progress: @escaping @Sendable (MacOSVMProgress) -> Void
  ) {
    let leftovers = [
      MacOSVMBundleLayout(workDirectory: work).root,
      MacOSVMWorkLayout(workDirectory: work).ipswDirectory,
    ].filter { FileManager.default.fileExists(atPath: $0.path) }
    guard !leftovers.isEmpty else { return }
    progress(MacOSVMProgress(stage: .cleaningUp))
    for leftover in leftovers {
      do {
        try FileManager.default.removeItem(at: leftover)
      } catch {
        logger.error(
          "Couldn’t remove \(leftover.lastPathComponent, privacy: .public) from the macOS VM work directory: \(error.localizedDescription, privacy: .public)"
        )
      }
    }
  }

  static var hardwareModel: MacOSVMHardwareModel {
    resolvedHardwareModel(
      override: UserDefaults.standard.string(forKey: hardwareModelDefaultsKey),
      developerBuild: InstallerBuildProfile.current == .developer,
      log: { logger.error("\($0, privacy: .public)") })
  }

  static func resolvedHardwareModel(
    override: String?, developerBuild: Bool, log: (String) -> Void = { _ in }
  ) -> MacOSVMHardwareModel {
    guard let override else { return .default }
    guard developerBuild else {
      log(
        "\(hardwareModelDefaultsKey) is set but only developer builds read it; using \(MacOSVMHardwareModel.default.rawValue)"
      )
      return .default
    }
    guard let model = MacOSVMHardwareModel(cliValue: override) else {
      log(
        "\(hardwareModelDefaultsKey) “\(override)” isn’t a hardware model; using \(MacOSVMHardwareModel.default.rawValue)"
      )
      return .default
    }
    return model
  }

  static func transferDirectory(
    physicalStore: String,
    ensureTransferPartition: @escaping @Sendable (String) async throws -> String,
    readPartitionMap: @Sendable (String) throws -> MacOSVMPartitionMap = {
      try partitionMap(physicalStore: $0)
    },
    readMountPoint: @Sendable (String) -> URL? = { mountPoint(of: $0) },
    mountPartition: @Sendable (String) throws -> Void = { identifier in
      _ = try run(diskutil, ["mount", identifier])
    },
    unmountPartition: @Sendable (String) throws -> Void = { identifier in
      _ = try run(diskutil, ["unmount", identifier])
    },
    mountOwner: @Sendable (URL) -> uid_t? = { mountOwner(of: $0) },
    currentUser: uid_t = getuid(),
    isWritable: @Sendable (URL) -> Bool = { FileManager.default.isWritableFile(atPath: $0.path) }
  ) async throws -> URL {
    var partition = try existingPartition(in: readPartitionMap(physicalStore))
    if partition == nil {
      let created = try await ensureTransferPartition(physicalStore)
      partition = try existingPartition(in: readPartitionMap(physicalStore))
      guard partition?.deviceIdentifier == created else {
        throw Failure(message: "The VMXFER partition wasn’t found after creating it")
      }
    }
    guard let partition else {
      throw Failure(message: "The VMXFER partition wasn’t found after creating it")
    }
    let identifier = partition.deviceIdentifier
    if let mount = readMountPoint(identifier) {
      if isWritable(mount) { return mount }
      if mountOwner(mount) == currentUser {
        do {
          try unmountPartition(identifier)
        } catch {
          logger.error(
            "Couldn’t unmount this user’s read-only VMXFER mount: \(error.localizedDescription, privacy: .public)"
          )
        }
      }
    }
    if readMountPoint(identifier) != nil {
      _ = try await ensureTransferPartition(physicalStore)
    }
    if readMountPoint(identifier) == nil {
      try mountPartition(identifier)
    }
    guard let mount = readMountPoint(identifier) else {
      throw Failure(message: "The VMXFER partition couldn’t be mounted")
    }
    guard isWritable(mount) else {
      throw Failure(
        message: "The VMXFER partition at \(mount.path) can’t be written to by this user")
    }
    return mount
  }

  static func mountOwner(of mount: URL) -> uid_t? {
    var stats = statfs()
    guard statfs(mount.path, &stats) == 0 else { return nil }
    return stats.f_owner
  }

  private static func existingPartition(in map: MacOSVMPartitionMap) throws -> MacOSVMPartition? {
    do {
      return try map.existingTransferPartition()
    } catch {
      throw Failure(message: error.localizedDescription)
    }
  }

  static func workDirectory() throws -> URL {
    let work = try workDirectoryURL()
    try FileManager.default.createDirectory(at: work, withIntermediateDirectories: true)
    return work
  }

  static func workDirectoryURL() throws -> URL {
    let support = try FileManager.default.url(
      for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: false)
    return support.appendingPathComponent(InstallerBuildProfile.current.workspaceName)
      .appendingPathComponent("macos-vm", isDirectory: true)
  }

  static func helperURL() throws -> URL {
    let name = MacOSVMPin.restorerName
    let candidates = [
      Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/\(name)"),
      Bundle.main.executableURL?.deletingLastPathComponent().appendingPathComponent(name),
    ].compactMap { $0 }
    guard
      let found = candidates.first(where: { FileManager.default.isExecutableFile(atPath: $0.path) })
    else {
      throw Failure(message: "This installer has no \(name) helper")
    }
    return found
  }

  static let stallTimeout: Duration = .seconds(20 * 60)

  static let terminationGrace: Duration = .seconds(10)

  static let readerTimeout: Duration = .seconds(10)

  static func runHelper(
    arguments: [String], progress: @escaping @Sendable (MacOSVMProgress) -> Void
  ) async throws {
    try await runHelper(
      executable: helperURL(), arguments: arguments, stallTimeout: stallTimeout,
      progress: progress)
  }

  static func runHelper(
    executable: URL, arguments: [String], stallTimeout: Duration,
    terminationGrace: Duration = Self.terminationGrace,
    readerTimeout: Duration = Self.readerTimeout,
    keepAwake: KeepAwake = .noIdleSleep,
    now: @escaping @Sendable () -> SuspendingClock.Instant = { SuspendingClock.now },
    progress: @escaping @Sendable (MacOSVMProgress) -> Void
  ) async throws {
    let releaseKeepAwake = keepAwake.acquire()
    defer { releaseKeepAwake() }
    let process = Process()
    process.executableURL = executable
    process.arguments = arguments
    let output = Pipe()
    let errors = Pipe()
    process.standardOutput = output
    process.standardError = errors
    process.standardInput = FileHandle.nullDevice
    let lines = LineBuffer()
    let lastError = LastLine()
    let watchdog = StallWatchdog(timeout: stallTimeout, now: now)
    let launch = HelperLaunch(process, terminationGrace: terminationGrace)
    let readers = DispatchGroup()
    let report: @Sendable (Data) -> Void = { data in
      for line in lines.append(data) {
        if let decoded = MacOSVMProgress.decode(line: line) {
          watchdog.record(decoded)
          progress(decoded)
        }
      }
    }
    var pipeReaders = [PipeReader]()
    let status: Int32
    do {
      status = try await withTaskCancellationHandler {
        try await withCheckedThrowingContinuation { continuation in
          process.terminationHandler = { finished in
            launch.markExited()
            continuation.resume(returning: finished.terminationStatus)
          }
          do {
            guard try launch.start() else {
              process.terminationHandler = nil
              continuation.resume(throwing: CancellationError())
              return
            }
          } catch {
            process.terminationHandler = nil
            continuation.resume(throwing: error)
            return
          }
          pipeReaders = [
            PipeReader(output.fileHandleForReading, in: readers, consume: report),
            PipeReader(errors.fileHandleForReading, in: readers) { lastError.append($0) },
          ]
          watchdog.start { launch.stop() }
        }
      } onCancel: {
        launch.cancel()
      }
    } catch {
      for pipe in [output, errors] {
        try? pipe.fileHandleForReading.close()
        try? pipe.fileHandleForWriting.close()
      }
      throw error
    }
    watchdog.stop()
    if await !finished(readers, within: readerTimeout) {
      for reader in pipeReaders { reader.stop() }
      await finished(readers)
    }
    if launch.wasCancelled { throw CancellationError() }
    if status == 0 { return }
    if watchdog.hasFired {
      throw Failure(
        message:
          "The macOS VM step made no progress for \(Self.describe(stallTimeout)), so it was stopped"
      )
    }
    let message = lastError.value
    throw Failure(message: message.isEmpty ? "The macOS VM helper stopped (\(status))" : message)
  }

  final class PipeReader: @unchecked Sendable {
    private let lock = NSLock()
    private var stopping = false

    init(
      _ handle: FileHandle, in group: DispatchGroup,
      consume: @escaping @Sendable (Data) -> Void
    ) {
      group.enter()
      Thread { [self] in
        Self.read(handle.fileDescriptor, isStopping: { self.isStopping }, consume: consume)
        try? handle.close()
        group.leave()
      }.start()
    }

    func stop() { lock.withLock { stopping = true } }
    private var isStopping: Bool { lock.withLock { stopping } }

    private static func read(
      _ descriptor: Int32, isStopping: () -> Bool, consume: (Data) -> Void
    ) {
      var buffer = [UInt8](repeating: 0, count: 64 * 1024)
      var drainsLeft = 64
      while true {
        let stopping = isStopping()
        if stopping {
          if drainsLeft == 0 { return }
          drainsLeft -= 1
        }
        var poll = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
        let ready = Darwin.poll(&poll, 1, stopping ? 0 : 100)
        if ready < 0, errno == EINTR { continue }
        if ready < 0 { return }
        if ready == 0 {
          if stopping { return }
          continue
        }
        let count = buffer.withUnsafeMutableBytes {
          Darwin.read(descriptor, $0.baseAddress, $0.count)
        }
        if count < 0, errno == EINTR || errno == EAGAIN { continue }
        if count <= 0 { return }
        consume(Data(buffer[0..<count]))
      }
    }
  }

  private static func finished(_ group: DispatchGroup, within timeout: Duration) async -> Bool {
    await withCheckedContinuation { continuation in
      let once = ResumeOnce(continuation)
      group.notify(queue: .global()) { once.resume(true) }
      DispatchQueue.global().asyncAfter(deadline: .now() + dispatchInterval(timeout)) {
        once.resume(false)
      }
    }
  }

  private static func finished(_ group: DispatchGroup) async {
    await withCheckedContinuation { continuation in
      group.notify(queue: .global()) { continuation.resume() }
    }
  }

  static func describe(_ duration: Duration) -> String {
    let seconds = duration.components.seconds
    if seconds >= 120 { return "\(seconds / 60) minutes" }
    return seconds == 1 ? "1 second" : "\(max(seconds, 0)) seconds"
  }

  static func dispatchInterval(_ duration: Duration) -> DispatchTimeInterval {
    let (seconds, attoseconds) = duration.components
    return .nanoseconds(Int(seconds) * 1_000_000_000 + Int(attoseconds / 1_000_000_000))
  }

  private final class ResumeOnce: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Bool, Never>?
    init(_ continuation: CheckedContinuation<Bool, Never>) { self.continuation = continuation }
    func resume(_ value: Bool) {
      lock.withLock {
        continuation?.resume(returning: value)
        continuation = nil
      }
    }
  }

  struct KeepAwake: Sendable {
    let acquire: @Sendable () -> @Sendable () -> Void

    static let noIdleSleep = KeepAwake {
      var identifier = IOPMAssertionID(0)
      let created = IOPMAssertionCreateWithName(
        kIOPMAssertionTypeNoIdleSleep as CFString,
        IOPMAssertionLevel(kIOPMAssertionLevelOn),
        "Omarchy installer preparing the macOS VM" as CFString,
        &identifier)
      guard created == kIOReturnSuccess else {
        logger.error("Couldn’t keep the Mac awake for the macOS VM step (\(created))")
        return {}
      }
      let assertion = identifier
      return { IOPMAssertionRelease(assertion) }
    }
  }

  final class StallWatchdog: @unchecked Sendable {
    private let lock = NSLock()
    private let timeout: Duration
    private let now: @Sendable () -> SuspendingClock.Instant
    private var last: MacOSVMProgress?
    private var lastChange: SuspendingClock.Instant
    private var fired = false
    private var timer: DispatchSourceTimer?

    init(
      timeout: Duration,
      now: @escaping @Sendable () -> SuspendingClock.Instant = { SuspendingClock.now }
    ) {
      self.timeout = timeout
      self.now = now
      lastChange = now()
    }

    func record(_ report: MacOSVMProgress) {
      lock.withLock {
        guard report != last else { return }
        last = report
        lastChange = now()
      }
    }

    func start(onStall: @escaping @Sendable () -> Void) {
      let interval = min(timeout / 4, .seconds(30))
      let source = DispatchSource.makeTimerSource(queue: .global())
      source.schedule(
        deadline: .now() + MacOSVMStepRunner.dispatchInterval(interval),
        repeating: MacOSVMStepRunner.dispatchInterval(interval))
      source.setEventHandler { [weak self] in
        if self?.checkStalled() == true { onStall() }
      }
      lock.withLock { timer = source }
      source.resume()
    }

    func stop() {
      lock.withLock {
        timer?.cancel()
        timer = nil
      }
    }

    func checkStalled() -> Bool {
      lock.withLock {
        guard !fired, lastChange.duration(to: now()) >= timeout else { return false }
        fired = true
        return true
      }
    }

    var hasFired: Bool { lock.withLock { fired } }
  }

  final class HelperLaunch: @unchecked Sendable {
    private let lock = NSLock()
    private let process: Process
    private let terminationGrace: Duration
    private var cancelled = false
    private var started = false
    private var exited = false
    private var killScheduled = false

    init(_ process: Process, terminationGrace: Duration = MacOSVMStepRunner.terminationGrace) {
      self.process = process
      self.terminationGrace = terminationGrace
    }

    func start() throws -> Bool {
      try lock.withLock {
        guard !cancelled else { return false }
        try process.run()
        started = true
        return true
      }
    }

    func cancel() {
      lock.withLock {
        cancelled = true
        terminateLocked()
      }
    }

    func stop() {
      lock.withLock { terminateLocked() }
    }

    func markExited() {
      lock.withLock { exited = true }
    }

    private func terminateLocked() {
      guard started, !exited, process.isRunning else { return }
      process.terminate()
      guard !killScheduled else { return }
      killScheduled = true
      let pid = process.processIdentifier
      DispatchQueue.global().asyncAfter(
        deadline: .now() + MacOSVMStepRunner.dispatchInterval(terminationGrace)
      ) { [self] in
        lock.withLock {
          guard !exited, process.isRunning else { return }
          kill(pid, SIGKILL)
        }
      }
    }

    var wasCancelled: Bool { lock.withLock { cancelled } }
  }

  @discardableResult
  static func run(_ executable: String, _ arguments: [String]) throws -> Data {
    try output(of: MacOSVMCommand.run(executable, arguments, timeout: .seconds(300)), executable)
  }

  static func output(of result: MacOSVMCommand.Result, _ executable: String) throws -> Data {
    if result.succeeded { return result.output }
    let name = (executable as NSString).lastPathComponent
    if result.timedOut {
      throw Failure(
        message: "\(name) timed out before it finished, so its output wasn’t used. Try again.")
    }
    if result.truncated {
      let limit = MacOSVMCommand.defaultOutputLimit / (1024 * 1024)
      throw Failure(
        message:
          "\(name) printed more than \(limit) MiB, so its output was cut short and wasn’t used. "
          + "Eject disk images and external disks you don’t need, then try again.")
    }
    let text = result.errorText
    throw Failure(message: text.isEmpty ? "\(executable) failed" : text)
  }

  final class LineBuffer: @unchecked Sendable {
    private let lock = NSLock()
    private var pending = Data()
    func append(_ data: Data) -> [String] {
      lock.withLock {
        pending.append(data)
        var lines = [String]()
        while let newline = pending.firstIndex(of: UInt8(ascii: "\n")) {
          lines.append(String(decoding: pending[pending.startIndex..<newline], as: UTF8.self))
          pending.removeSubrange(pending.startIndex...newline)
        }
        return lines
      }
    }
  }

  final class LastLine: @unchecked Sendable {
    static let errorPrefix = "error: "
    static let limit = 16 * 1024
    private let lock = NSLock()
    private var bytes = Data()
    func append(_ data: Data) {
      lock.withLock {
        bytes.append(data)
        guard bytes.count > Self.limit else { return }
        var tail = Data(bytes.suffix(Self.limit))
        if let newline = tail.firstIndex(of: UInt8(ascii: "\n")) {
          tail = Data(tail[tail.index(after: newline)...])
        } else {
          while let first = tail.first, first & 0xC0 == 0x80 { tail.removeFirst() }
        }
        bytes = tail
      }
    }
    var value: String {
      lock.withLock {
        let text = String(decoding: bytes, as: UTF8.self)
        let lines = text.split(separator: "\n").map {
          $0.trimmingCharacters(in: .whitespaces)
        }.filter { !$0.isEmpty }
        if let error = lines.last(where: { $0.hasPrefix(Self.errorPrefix) }) {
          return String(error.dropFirst(Self.errorPrefix.count))
        }
        return lines.last ?? ""
      }
    }
  }
}
