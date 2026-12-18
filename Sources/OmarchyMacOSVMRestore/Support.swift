import CryptoKit
import Foundation
import OmarchyMacOSVM
import Synchronization

struct StepError: Error, CustomStringConvertible, Equatable {
  let description: String
  init(_ description: String) { self.description = description }
}

enum Reporter {
  nonisolated(unsafe) static var lastEmit: ContinuousClock.Instant?
  nonisolated(unsafe) static var lastStage: MacOSVMProgress.Stage?
  static let child = Mutex<Process?>(nil)
  static let stopped = Atomic<Bool>(false)
  static let signalQueue = DispatchQueue(label: "omarchy-macos-vm-restore.signals")

  static var stopRequested: Bool { stopped.load(ordering: .relaxed) }

  static func emit(_ progress: MacOSVMProgress) {
    let now = ContinuousClock.now
    if progress.stage == lastStage, progress.stage != .done, let lastEmit,
      lastEmit.duration(to: now) < .seconds(1)
    {
      return
    }
    lastEmit = now
    lastStage = progress.stage
    do {
      try FileHandle.standardOutput.write(contentsOf: progress.encodedLine())
    } catch {
      stop("the installer quit")
    }
  }

  static func fail(_ message: String) -> Never {
    terminateChild()
    try? FileHandle.standardError.write(contentsOf: Data("error: \(message)\n".utf8))
    exit(1)
  }

  static func terminateChild() {
    child.withLock { process in
      if let process { terminateAndWait(process) }
    }
  }

  static func terminateAndWait(_ process: Process, grace: Duration = .seconds(2)) {
    guard process.isRunning else { return }
    process.terminate()
    let deadline = ContinuousClock.now + grace
    while process.isRunning && ContinuousClock.now < deadline { usleep(20_000) }
    if process.isRunning { kill(process.processIdentifier, SIGKILL) }
    process.waitUntilExit()
  }

  static func stop(_ message: String) -> Never {
    stopped.store(true, ordering: .relaxed)
    fail(message)
  }

  static func installTerminationHandler() {
    signal(SIGPIPE, SIG_IGN)
    for value in [SIGTERM, SIGINT] {
      signal(value, SIG_IGN)
      let source = DispatchSource.makeSignalSource(signal: value, queue: signalQueue)
      source.setEventHandler { stop("stopped") }
      source.resume()
      sources.append(source)
    }
  }
  nonisolated(unsafe) static var sources = [DispatchSourceSignal]()

  static func stopWhenParentExits() {
    let parent = getppid()
    let timer = DispatchSource.makeTimerSource(queue: signalQueue)
    timer.schedule(deadline: .now() + 5, repeating: 5)
    timer.setEventHandler {
      if getppid() != parent { stop("the installer quit") }
    }
    timer.resume()
    parentTimer = timer
  }
  nonisolated(unsafe) static var parentTimer: DispatchSourceTimer?
}

final class WorkLock {
  private let descriptor: Int32

  private init(descriptor: Int32) { self.descriptor = descriptor }

  deinit { close(descriptor) }

  static func acquire(_ work: URL, waitingUpTo timeout: Duration = .seconds(30)) throws
    -> WorkLock
  {
    try FileManager.default.createDirectory(at: work, withIntermediateDirectories: true)
    let path = work.appendingPathComponent(".lock").path
    let descriptor = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0o600)
    guard descriptor >= 0 else {
      throw StepError("cannot open \(path): \(String(cString: strerror(errno)))")
    }
    let deadline = ContinuousClock.now + timeout
    while flock(descriptor, LOCK_EX | LOCK_NB) != 0 {
      let error = errno
      guard error == EWOULDBLOCK || error == EINTR, ContinuousClock.now < deadline else {
        close(descriptor)
        throw StepError(
          error == EWOULDBLOCK
            ? "another omarchy-macos-vm-restore is using \(work.path)"
            : "cannot lock \(path): \(String(cString: strerror(error)))")
      }
      usleep(200_000)
    }
    return WorkLock(descriptor: descriptor)
  }
}

enum Files {
  static func available(_ url: URL) -> UInt64 {
    let values = try? url.resourceValues(forKeys: [
      .volumeAvailableCapacityForImportantUsageKey, .volumeAvailableCapacityKey,
    ])
    if let important = values?.volumeAvailableCapacityForImportantUsage, important > 0 {
      return UInt64(important)
    }
    if let available = values?.volumeAvailableCapacity, available > 0 {
      return UInt64(available)
    }
    var stats = statfs()
    if statfs(url.path, &stats) == 0 {
      return UInt64(stats.f_bavail) * UInt64(stats.f_bsize)
    }
    return UInt64(max(0, values?.volumeAvailableCapacity ?? 0))
  }

  static func size(_ url: URL) -> UInt64 {
    ((try? FileManager.default.attributesOfItem(atPath: url.path)[.size]) as? NSNumber)?
      .uint64Value ?? 0
  }

  static func allocated(_ url: URL) -> UInt64 {
    let values = try? url.resourceValues(forKeys: [.totalFileAllocatedSizeKey])
    return UInt64(max(0, values?.totalFileAllocatedSize ?? 0))
  }

  static func exists(_ url: URL) -> Bool { FileManager.default.fileExists(atPath: url.path) }

  static func remove(_ url: URL) throws {
    if exists(url) { try FileManager.default.removeItem(at: url) }
  }

  static func write(_ data: Data, to url: URL) throws {
    let temporary = url.deletingLastPathComponent()
      .appendingPathComponent(".\(url.lastPathComponent).partial")
    try data.write(to: temporary)
    guard rename(temporary.path, url.path) == 0 else {
      let error = String(cString: strerror(errno))
      try? FileManager.default.removeItem(at: temporary)
      throw StepError("cannot replace \(url.path): \(error)")
    }
  }

  static func digest<H: HashFunction>(
    _ url: URL, using _: H.Type, progress: (UInt64) -> Void = { _ in },
    stopWhen shouldStop: () -> Bool = { Reporter.stopRequested }
  ) throws -> String {
    let handle = try FileHandle(forReadingFrom: url)
    defer { try? handle.close() }
    var hasher = H()
    var total: UInt64 = 0
    while true {
      if shouldStop() { throw StepError("stopped") }
      let chunk = try autoreleasepool { try handle.read(upToCount: 8 * 1024 * 1024) }
      guard let chunk, !chunk.isEmpty else { break }
      hasher.update(data: chunk)
      total += UInt64(chunk.count)
      progress(total)
    }
    return hasher.finalize().map { String(format: "%02x", $0) }.joined()
  }
}

enum Subprocess {
  @MainActor
  static func run(
    _ executable: String, _ arguments: [String], environment: [String: String]? = nil,
    poll: @escaping () -> Void = {}
  ) async throws -> Int32 {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: executable)
    process.arguments = arguments
    if let environment {
      process.environment = ProcessInfo.processInfo.environment.merging(environment) { $1 }
    }
    process.standardInput = FileHandle.nullDevice
    process.standardOutput = FileHandle.standardError
    process.standardError = FileHandle.standardError
    try Reporter.child.withLock { child in
      guard !Reporter.stopRequested else { throw StepError("stopped") }
      try process.run()
      child = process
    }
    defer {
      Reporter.child.withLock { child in
        Reporter.terminateAndWait(process)
        child = nil
      }
    }
    while process.isRunning {
      if Reporter.stopRequested {
        throw StepError("stopped")
      }
      poll()
      try await Task.sleep(nanoseconds: 2_000_000_000)
    }
    return process.terminationStatus
  }

  static func output(_ executable: String, _ arguments: [String]) throws -> String {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: executable)
    process.arguments = arguments
    let pipe = Pipe()
    process.standardInput = FileHandle.nullDevice
    process.standardOutput = pipe
    process.standardError = FileHandle.nullDevice
    do { try process.run() } catch {
      throw StepError("cannot run \(executable): \(error.localizedDescription)")
    }
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    guard process.terminationReason == .exit, process.terminationStatus == 0 else {
      throw StepError("\(executable) failed (status \(process.terminationStatus))")
    }
    return String(decoding: data, as: UTF8.self)
  }
}
