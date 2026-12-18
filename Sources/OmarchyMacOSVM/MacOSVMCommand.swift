import Darwin
import Foundation

public enum MacOSVMCommand {
  public static let unknownStatus: Int32 = -1

  public struct Result: Sendable {
    public let status: Int32
    public let exited: Bool
    public let timedOut: Bool
    public let output: Data
    public let errorOutput: Data
    public let outputTruncated: Bool
    public let errorOutputTruncated: Bool

    public init(
      status: Int32, exited: Bool, timedOut: Bool, output: Data, errorOutput: Data,
      outputTruncated: Bool = false, errorOutputTruncated: Bool = false
    ) {
      self.status = status
      self.exited = exited
      self.timedOut = timedOut
      self.output = output
      self.errorOutput = errorOutput
      self.outputTruncated = outputTruncated
      self.errorOutputTruncated = errorOutputTruncated
    }

    public var truncated: Bool { outputTruncated || errorOutputTruncated }

    public var succeeded: Bool { exited && status == 0 && !timedOut && !truncated }

    public var errorText: String {
      String(decoding: errorOutput, as: UTF8.self)
        .trimmingCharacters(in: .whitespacesAndNewlines)
    }
  }

  public struct SetupError: Error, LocalizedError, Equatable, Sendable {
    public let step: String
    public let code: Int32

    public var errorDescription: String? {
      "Couldn’t prepare to run a command: \(step) failed (\(String(cString: strerror(code))))."
    }
  }

  public static let defaultOutputLimit = 16 * 1024 * 1024

  static let readChunkBytes = 64 * 1024
  static let readsPerPass = 8

  static let terminateGrace: Duration = .seconds(2)
  static let killGrace: Duration = .seconds(2)
  private static let pollSliceMilliseconds: Int32 = 20

  public static func run(
    _ executable: String, _ arguments: [String],
    environment: [String: String]? = nil,
    timeout: Duration = .seconds(300),
    outputLimit: Int = defaultOutputLimit
  ) throws -> Result {
    let outPipe = try makePipe()
    let errPipe: (read: Int32, write: Int32)
    do { errPipe = try makePipe() } catch {
      close(outPipe.read)
      close(outPipe.write)
      throw error
    }
    let pid: pid_t
    do {
      pid = try spawn(
        executable, arguments, environment: environment,
        stdout: outPipe.write, stderr: errPipe.write)
    } catch {
      for fd in [outPipe.read, outPipe.write, errPipe.read, errPipe.write] { close(fd) }
      throw error
    }
    let clock = ContinuousClock()
    let deadline = clock.now.advanced(by: max(timeout, .zero))
    close(outPipe.write)
    close(errPipe.write)

    let limit = max(outputLimit, 0)
    var streams = [Stream(fd: outPipe.read, limit: limit), Stream(fd: errPipe.read, limit: limit)]
    var buffer = [UInt8](repeating: 0, count: readChunkBytes)
    defer { for stream in streams where stream.fd >= 0 { close(stream.fd) } }

    var waitStatus: Int32?
    var reaped = false
    var timedOut = false
    var sentTerm = false
    var sentKill = false
    var killDeadline = deadline
    var reapGiveUp = deadline

    while true {
      let now = clock.now

      if !reaped {
        switch reap(pid) {
        case .exited(let status):
          waitStatus = status
          reaped = true
        case .lost:
          reaped = true
        case .running:
          break
        }
      }

      if !reaped {
        if !sentTerm, now >= deadline {
          timedOut = true
          sentTerm = true
          kill(pid, SIGTERM)
          killDeadline = now.advanced(by: terminateGrace)
        } else if sentTerm, !sentKill, now >= killDeadline {
          sentKill = true
          kill(pid, SIGKILL)
          reapGiveUp = now.advanced(by: killGrace)
        } else if sentKill, now >= reapGiveUp {
          reapInBackground(pid)
          reaped = true
        }
      }

      if reaped, sentTerm || now >= deadline {
        for index in streams.indices where streams[index].fd >= 0 {
          streams[index].drain(using: &buffer)
        }
        if streams.contains(where: { $0.fd >= 0 }) { timedOut = true }
        break
      }

      let open = streams.indices.filter { streams[$0].fd >= 0 }
      if reaped, open.isEmpty { break }

      let wake: Int32
      if reaped {
        wake = milliseconds(until: deadline, from: now)
      } else {
        let next = sentKill ? reapGiveUp : sentTerm ? killDeadline : deadline
        wake = min(pollSliceMilliseconds, milliseconds(until: next, from: now))
      }
      if open.isEmpty {
        var none = pollfd()
        _ = poll(&none, 0, wake)
        continue
      }
      var fds = open.map { pollfd(fd: streams[$0].fd, events: Int16(POLLIN), revents: 0) }
      let ready = poll(&fds, nfds_t(fds.count), wake)
      if ready < 0 {
        if errno != EINTR { usleep(useconds_t(pollSliceMilliseconds) * 1_000) }
        continue
      }
      for (slot, index) in open.enumerated() where fds[slot].revents != 0 {
        streams[index].drain(using: &buffer)
      }
    }

    let status: Int32
    let exited: Bool
    if let waitStatus {
      exited = (waitStatus & 0x7f) == 0
      status = exited ? (waitStatus >> 8) & 0xff : waitStatus & 0x7f
    } else {
      exited = false
      status = unknownStatus
    }
    return Result(
      status: status,
      exited: exited,
      timedOut: timedOut,
      output: streams[0].data,
      errorOutput: streams[1].data,
      outputTruncated: streams[0].truncated,
      errorOutputTruncated: streams[1].truncated)
  }

  private struct Stream {
    var fd: Int32
    let limit: Int
    var data = Data()
    var truncated = false

    mutating func drain(using buffer: inout [UInt8]) {
      var reads = 0
      while fd >= 0, reads < MacOSVMCommand.readsPerPass {
        let count = buffer.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
        if count > 0 {
          reads += 1
          let room = max(limit - data.count, 0)
          if count > room { truncated = true }
          if room > 0 { data.append(contentsOf: buffer[0..<min(count, room)]) }
        } else if count == 0 {
          close(fd)
          fd = -1
        } else if errno == EINTR {
          continue
        } else if errno == EAGAIN || errno == EWOULDBLOCK {
          return
        } else {
          close(fd)
          fd = -1
        }
      }
    }
  }

  private enum ReapState {
    case running
    case exited(Int32)
    case lost
  }

  private static func reap(_ pid: pid_t) -> ReapState {
    var status: Int32 = 0
    while true {
      let result = waitpid(pid, &status, WNOHANG)
      if result == pid { return .exited(status) }
      if result == 0 { return .running }
      if errno == EINTR { continue }
      return .lost
    }
  }

  private static func reapInBackground(_ pid: pid_t) {
    Thread.detachNewThread {
      var status: Int32 = 0
      while waitpid(pid, &status, 0) < 0, errno == EINTR {}
    }
  }

  private static func milliseconds(
    until instant: ContinuousClock.Instant, from now: ContinuousClock.Instant
  ) -> Int32 {
    let left = now.duration(to: instant)
    if left <= .zero { return 0 }
    let (seconds, attoseconds) = left.components
    let ms = seconds * 1_000 + (attoseconds + 999_999_999_999_999) / 1_000_000_000_000_000
    return Int32(clamping: ms)
  }

  private static func makePipe() throws -> (read: Int32, write: Int32) {
    var fds: [Int32] = [-1, -1]
    guard pipe(&fds) == 0 else {
      throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
    }
    do {
      for index in fds.indices { fds[index] = try closeOnExecAboveStandardStreams(fds[index]) }
      let flags = fcntl(fds[0], F_GETFL)
      guard flags >= 0 else { throw SetupError(step: "fcntl(F_GETFL)", code: errno) }
      guard fcntl(fds[0], F_SETFL, flags | O_NONBLOCK) == 0 else {
        throw SetupError(step: "fcntl(F_SETFL, O_NONBLOCK)", code: errno)
      }
    } catch {
      for fd in fds where fd >= 0 { close(fd) }
      throw error
    }
    return (fds[0], fds[1])
  }

  static func closeOnExecAboveStandardStreams(_ fd: Int32) throws -> Int32 {
    if fd > STDERR_FILENO {
      guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 else {
        throw SetupError(step: "fcntl(F_SETFD, FD_CLOEXEC)", code: errno)
      }
      return fd
    }
    let moved = fcntl(fd, F_DUPFD_CLOEXEC, STDERR_FILENO + 1)
    guard moved >= 0 else { throw SetupError(step: "fcntl(F_DUPFD_CLOEXEC)", code: errno) }
    close(fd)
    return moved
  }

  private static func check(_ result: Int32, _ step: String) throws {
    guard result == 0 else { throw SetupError(step: step, code: result) }
  }

  private static func spawn(
    _ executable: String, _ arguments: [String], environment: [String: String]?,
    stdout: Int32, stderr: Int32
  ) throws -> pid_t {
    var actions: posix_spawn_file_actions_t?
    var attributes: posix_spawnattr_t?
    try check(posix_spawn_file_actions_init(&actions), "posix_spawn_file_actions_init")
    defer { posix_spawn_file_actions_destroy(&actions) }
    try check(posix_spawnattr_init(&attributes), "posix_spawnattr_init")
    defer { posix_spawnattr_destroy(&attributes) }

    try check(
      posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0),
      "posix_spawn_file_actions_addopen(/dev/null)")
    try check(
      posix_spawn_file_actions_adddup2(&actions, stdout, STDOUT_FILENO),
      "posix_spawn_file_actions_adddup2(stdout)")
    try check(
      posix_spawn_file_actions_adddup2(&actions, stderr, STDERR_FILENO),
      "posix_spawn_file_actions_adddup2(stderr)")

    var allSignals = sigset_t()
    var noSignals = sigset_t()
    guard sigfillset(&allSignals) == 0 else { throw SetupError(step: "sigfillset", code: errno) }
    guard sigemptyset(&noSignals) == 0 else { throw SetupError(step: "sigemptyset", code: errno) }
    try check(
      posix_spawnattr_setsigdefault(&attributes, &allSignals), "posix_spawnattr_setsigdefault")
    try check(posix_spawnattr_setsigmask(&attributes, &noSignals), "posix_spawnattr_setsigmask")
    try check(
      posix_spawnattr_setflags(
        &attributes,
        Int16(POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK)),
      "posix_spawnattr_setflags")

    let argv = [executable] + arguments
    let envp =
      environment.map { $0.map { "\($0.key)=\($0.value)" } }
      ?? ProcessInfo.processInfo.environment.map { "\($0.key)=\($0.value)" }
    let cArgv = argv.map { strdup($0) } + [nil]
    let cEnvp = envp.map { strdup($0) } + [nil]
    defer {
      for pointer in cArgv { free(pointer) }
      for pointer in cEnvp { free(pointer) }
    }
    var pid: pid_t = 0
    let error = posix_spawn(&pid, executable, &actions, &attributes, cArgv, cEnvp)
    guard error == 0 else {
      throw POSIXError(POSIXErrorCode(rawValue: error) ?? .EIO)
    }
    return pid
  }
}
