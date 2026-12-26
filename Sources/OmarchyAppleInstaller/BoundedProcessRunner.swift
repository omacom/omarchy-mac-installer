#if os(macOS)
  import Darwin
  import Foundation

  public enum BoundedProcessError: Error, Equatable, Sendable {
    case setupFailed
    case timedOut(TimeInterval)
    case nonZeroExit(status: Int32, stderrLastLine: String?)
    case outputTruncated
  }

  struct BoundedProcessResult: Equatable, Sendable {
    let stdout: Data
    let stderr: Data
    let exitedNormally: Bool
    let terminationStatus: Int32
    let outputTruncated: Bool

    init(
      stdout: Data,
      stderr: Data,
      exitedNormally: Bool,
      terminationStatus: Int32,
      outputTruncated: Bool = false
    ) {
      self.stdout = stdout
      self.stderr = stderr
      self.exitedNormally = exitedNormally
      self.terminationStatus = terminationStatus
      self.outputTruncated = outputTruncated
    }

    var stdoutText: String {
      String(decoding: stdout, as: UTF8.self)
        .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    var stderrText: String {
      String(decoding: stderr, as: UTF8.self)
        .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    var stderrLastLine: String? {
      String(decoding: stderr, as: UTF8.self)
        .split(whereSeparator: \.isNewline)
        .map { $0.trimmingCharacters(in: .whitespaces) }
        .last { !$0.isEmpty }
        .map { String($0.prefix(300)) }
    }
  }

  /// Runs a fixed executable with concurrent bounded stdout/stderr draining and
  /// an optional wall-clock timeout. Timed-out processes receive SIGTERM, then
  /// SIGKILL after 500 ms if they do not exit; if a child stays uninterruptible
  /// after 2 s, reaping is detached asynchronously so callers never wedge.
  public enum BoundedProcessRunner {
    public static let defaultEnvironment = [
      "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
      "LC_ALL": "C",
    ]

    public static func run(
      executable: String,
      arguments: [String],
      timeout: TimeInterval? = nil,
      outputLimit: Int = 8 * 1_024 * 1_024,
      errorLimit: Int = 16_384,
      environment: [String: String] = defaultEnvironment
    ) throws -> Data {
      let result = try runCapturingResult(
        executable: executable,
        arguments: arguments,
        timeout: timeout,
        outputLimit: outputLimit,
        errorLimit: errorLimit,
        environment: environment,
        drainStderrOnSuccess: false
      )
      guard result.exitedNormally, result.terminationStatus == 0 else {
        throw BoundedProcessError.nonZeroExit(
          status: result.terminationStatus,
          stderrLastLine: result.stderrLastLine
        )
      }
      guard !result.outputTruncated else {
        throw BoundedProcessError.outputTruncated
      }
      return result.stdout
    }

    static func runCapturingResult(
      executable: String,
      arguments: [String],
      timeout: TimeInterval? = nil,
      outputLimit: Int = 8 * 1_024 * 1_024,
      errorLimit: Int = 16_384,
      environment: [String: String] = defaultEnvironment,
      drainStderrOnSuccess: Bool = true
    ) throws -> BoundedProcessResult {
      let process = Process()
      process.executableURL = URL(fileURLWithPath: executable)
      process.arguments = arguments
      process.environment = environment
      let outputPipe = Pipe()
      let errorPipe = Pipe()
      process.standardOutput = outputPipe
      process.standardError = errorPipe
      process.standardInput = FileHandle.nullDevice

      let output = BoundedStandardErrorCollector(limit: outputLimit)
      let errors = BoundedStandardErrorCollector(limit: errorLimit)
      do {
        try output.start(reading: outputPipe.fileHandleForReading)
        try errors.start(reading: errorPipe.fileHandleForReading)
      } catch {
        output.cancel()
        errors.cancel()
        throw BoundedProcessError.setupFailed
      }
      defer {
        output.cancel()
        errors.cancel()
      }

      let exited = DispatchSemaphore(value: 0)
      process.terminationHandler = { _ in exited.signal() }
      do {
        try process.run()
      } catch {
        throw BoundedProcessError.setupFailed
      }
      // Close parent's copies of the write ends so pipe EOF fires as soon as the
      // child exits (and cannot hang if any grandchild died cleanly).
      try? outputPipe.fileHandleForWriting.close()
      try? errorPipe.fileHandleForWriting.close()

      if let timeout {
        let nanoseconds = Int(max(0.01, timeout) * 1_000_000_000)
        if exited.wait(timeout: .now() + .nanoseconds(nanoseconds)) == .timedOut {
          let pid = process.processIdentifier
          process.terminate()
          var reaped = exited.wait(timeout: .now() + .milliseconds(500)) == .success
          if !reaped, pid > 0 {
            _ = Darwin.kill(pid, SIGKILL)
            reaped = exited.wait(timeout: .now() + .seconds(2)) == .success
          }
          if reaped {
            process.waitUntilExit()
          } else {
            // Uninterruptible child: never block the caller indefinitely after
            // SIGKILL; detach an asynchronous reaper and fail promptly.
            DispatchQueue.global(qos: .utility).async {
              process.waitUntilExit()
            }
          }
          throw BoundedProcessError.timedOut(timeout)
        }
      } else {
        exited.wait()
      }
      process.waitUntilExit()

      let exitedNormally = process.terminationReason == .exit
      let terminationStatus = process.terminationStatus
      let drainDeadline: DispatchTime = .now() + 5
      let stdoutFinished = output.finish(timeout: drainDeadline)
      let shouldDrainStderr = drainStderrOnSuccess || !(exitedNormally && terminationStatus == 0)
      let stderrFinished =
        shouldDrainStderr
        ? errors.finish(timeout: drainDeadline)
        : (data: Data(), truncated: false)
      return BoundedProcessResult(
        stdout: stdoutFinished.data,
        stderr: stderrFinished.data,
        exitedNormally: exitedNormally,
        terminationStatus: terminationStatus,
        outputTruncated: stdoutFinished.truncated
      )
    }
  }
#endif
