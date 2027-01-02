import Darwin
import Foundation
import OmarchyInstallerSystem

public enum InstallerAppInstanceLeaseError: Error, Equatable, Sendable {
  case alreadyRunning
  case unsafeLockPath
  case systemCallFailed
}

/// Identifies the process holding `instance.lock` so a second launch can either
/// activate a matching GUI window or tell the user which running process holds
/// the lock.
public struct InstallerAppInstanceLeaseHolder: Equatable, Sendable, Codable {
  public let pid: pid_t
  public let executablePath: String?
  public let bundleIdentifier: String?
  public let isSimulation: Bool

  public init(
    pid: pid_t,
    executablePath: String? = nil,
    bundleIdentifier: String? = nil,
    isSimulation: Bool = false
  ) {
    self.pid = pid
    self.executablePath = executablePath
    self.bundleIdentifier = bundleIdentifier
    self.isSimulation = isSimulation
  }

  private enum CodingKeys: String, CodingKey {
    case pid
    case executablePath
    case bundleIdentifier
    case isSimulation
  }

  public init(from decoder: Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    let pid = try container.decode(pid_t.self, forKey: .pid)
    guard pid > 0 else {
      throw DecodingError.dataCorruptedError(
        forKey: .pid,
        in: container,
        debugDescription: "Lock holder PID must be positive"
      )
    }
    self.pid = pid
    self.executablePath = try container.decodeIfPresent(String.self, forKey: .executablePath)
    self.bundleIdentifier = try container.decodeIfPresent(String.self, forKey: .bundleIdentifier)
    self.isSimulation = try container.decodeIfPresent(Bool.self, forKey: .isSimulation) ?? false
  }
}

/// A per-user advisory lease that prevents automation or `open -n` from
/// accumulating installer processes. The kernel releases the lease if the app
/// exits or crashes, so a stale PID cannot strand future launches.
public final class InstallerAppInstanceLease {
  private static let maxMetadataBytes = 8192

  private var descriptor: Int32?

  private init(descriptor: Int32) {
    self.descriptor = descriptor
  }

  deinit {
    release()
  }

  public static func defaultLockFileURL() throws -> URL {
    guard
      let caches = FileManager.default.urls(
        for: .cachesDirectory,
        in: .userDomainMask
      ).first
    else {
      throw InstallerAppInstanceLeaseError.unsafeLockPath
    }
    return
      caches
      .appendingPathComponent(InstallerProductIdentity.appIdentifier, isDirectory: true)
      .appendingPathComponent("instance.lock", isDirectory: false)
  }

  public static func currentProcessHolder() -> InstallerAppInstanceLeaseHolder {
    let pid = Darwin.getpid()
    #if DEBUG
      let isSimulation = ProcessInfo.processInfo.arguments.contains("--simulate")
    #else
      let isSimulation = false
    #endif
    return InstallerAppInstanceLeaseHolder(
      pid: pid,
      executablePath: executablePath(for: pid) ?? Bundle.main.executablePath,
      bundleIdentifier: Bundle.main.bundleIdentifier,
      isSimulation: isSimulation
    )
  }

  public static func executablePath(for pid: pid_t) -> String? {
    guard pid > 0 else { return nil }
    var buffer = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
    let length = buffer.withUnsafeMutableBufferPointer { pointer in
      proc_pidpath(pid, pointer.baseAddress, UInt32(pointer.count))
    }
    guard length > 0 else { return nil }
    let bytes = buffer.prefix(Int(length)).map { UInt8(bitPattern: $0) }
    return String(decoding: bytes, as: UTF8.self)
  }

  public static func acquire(at lockFile: URL) throws -> InstallerAppInstanceLease {
    try acquire(at: lockFile, holder: currentProcessHolder())
  }

  public static func acquire(
    at lockFile: URL,
    holder: InstallerAppInstanceLeaseHolder?
  ) throws -> InstallerAppInstanceLease {
    guard lockFile.isFileURL, lockFile.path.hasPrefix("/") else {
      throw InstallerAppInstanceLeaseError.unsafeLockPath
    }

    let directory = lockFile.deletingLastPathComponent()
    try ensurePrivateDirectory(directory)

    let descriptor = Darwin.open(
      lockFile.path,
      O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW,
      mode_t(S_IRUSR | S_IWUSR)
    )
    guard descriptor >= 0 else {
      if errno == ELOOP {
        throw InstallerAppInstanceLeaseError.unsafeLockPath
      }
      throw InstallerAppInstanceLeaseError.systemCallFailed
    }

    do {
      try validateLockFile(descriptor)
      guard omarchy_installer_flock(descriptor, LOCK_EX | LOCK_NB) == 0 else {
        if errno == EWOULDBLOCK || errno == EAGAIN {
          throw InstallerAppInstanceLeaseError.alreadyRunning
        }
        throw InstallerAppInstanceLeaseError.systemCallFailed
      }
      if let holder {
        writeHolder(holder, to: descriptor)
      }
      return InstallerAppInstanceLease(descriptor: descriptor)
    } catch {
      Darwin.close(descriptor)
      throw error
    }
  }

  /// Reads the lock holder metadata recorded in `lockFile` without following
  /// symlinks or trusting unsafe directories. Returns `nil` for empty, older,
  /// malformed, or unsafe lock files.
  public static func readRecordedHolder(at lockFile: URL) -> InstallerAppInstanceLeaseHolder? {
    guard lockFile.isFileURL, lockFile.path.hasPrefix("/") else {
      return nil
    }
    let directory = lockFile.deletingLastPathComponent()
    guard (try? validatePrivateDirectory(directory)) != nil else {
      return nil
    }

    let descriptor = Darwin.open(lockFile.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
    guard descriptor >= 0 else {
      return nil
    }
    defer {
      Darwin.close(descriptor)
    }

    guard (try? validateLockFile(descriptor)) != nil,
      let data = readBoundedData(from: descriptor, limit: maxMetadataBytes)
    else {
      return nil
    }
    return parseHolder(from: data)
  }

  /// Reads and verifies the lock holder against live process state so stale or
  /// recycled PIDs from crashed or older launches are never reported as active.
  public static func readLiveHolder(
    at lockFile: URL,
    currentPID: pid_t = Darwin.getpid(),
    executablePathForPID: (pid_t) -> String? = InstallerAppInstanceLease.executablePath(for:)
  ) -> InstallerAppInstanceLeaseHolder? {
    guard let recorded = readRecordedHolder(at: lockFile),
      recorded.pid > 0,
      recorded.pid != currentPID
    else {
      return nil
    }

    guard let livePath = executablePathForPID(recorded.pid), !livePath.isEmpty else {
      return nil
    }

    if let recordedPath = recorded.executablePath, !recordedPath.isEmpty {
      guard normalizePath(livePath) == normalizePath(recordedPath) else {
        return nil
      }
    }

    return InstallerAppInstanceLeaseHolder(
      pid: recorded.pid,
      executablePath: livePath,
      bundleIdentifier: recorded.bundleIdentifier,
      isSimulation: recorded.isSimulation
    )
  }

  public func release() {
    guard let descriptor else { return }
    self.descriptor = nil
    while Darwin.ftruncate(descriptor, 0) != 0 && errno == EINTR {}
    _ = omarchy_installer_flock(descriptor, LOCK_UN)
    Darwin.close(descriptor)
  }

  private static func ensurePrivateDirectory(_ directory: URL) throws {
    var information = stat()
    if Darwin.lstat(directory.path, &information) != 0 {
      guard errno == ENOENT else {
        throw InstallerAppInstanceLeaseError.systemCallFailed
      }
      guard Darwin.mkdir(directory.path, mode_t(0o700)) == 0 || errno == EEXIST else {
        throw InstallerAppInstanceLeaseError.systemCallFailed
      }
      guard Darwin.lstat(directory.path, &information) == 0 else {
        throw InstallerAppInstanceLeaseError.systemCallFailed
      }
    }
    try validateDirectoryMetadata(information)
  }

  private static func validatePrivateDirectory(_ directory: URL) throws {
    var information = stat()
    guard Darwin.lstat(directory.path, &information) == 0 else {
      throw InstallerAppInstanceLeaseError.systemCallFailed
    }
    try validateDirectoryMetadata(information)
  }

  private static func validateDirectoryMetadata(_ information: stat) throws {
    let fileType = information.st_mode & mode_t(S_IFMT)
    let unsafePermissions = information.st_mode & mode_t(S_IWGRP | S_IWOTH)
    guard
      fileType == mode_t(S_IFDIR),
      information.st_uid == Darwin.getuid(),
      unsafePermissions == 0
    else {
      throw InstallerAppInstanceLeaseError.unsafeLockPath
    }
  }

  private static func validateLockFile(_ descriptor: Int32) throws {
    var information = stat()
    guard Darwin.fstat(descriptor, &information) == 0 else {
      throw InstallerAppInstanceLeaseError.systemCallFailed
    }
    let fileType = information.st_mode & mode_t(S_IFMT)
    let unsafePermissions = information.st_mode & mode_t(S_IWGRP | S_IWOTH)
    guard
      fileType == mode_t(S_IFREG),
      information.st_uid == Darwin.getuid(),
      unsafePermissions == 0
    else {
      throw InstallerAppInstanceLeaseError.unsafeLockPath
    }
  }

  private static func writeHolder(_ holder: InstallerAppInstanceLeaseHolder, to descriptor: Int32) {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys]
    guard var data = try? encoder.encode(holder) else {
      return
    }
    data.append(0x0A)

    while Darwin.ftruncate(descriptor, 0) != 0 {
      if errno == EINTR { continue }
      return
    }
    guard Darwin.lseek(descriptor, 0, SEEK_SET) == 0 else {
      return
    }
    data.withUnsafeBytes { rawBuffer in
      guard let baseAddress = rawBuffer.baseAddress else { return }
      var written = 0
      while written < rawBuffer.count {
        let result = Darwin.write(
          descriptor,
          baseAddress.advanced(by: written),
          rawBuffer.count - written
        )
        if result > 0 {
          written += result
        } else if result < 0 && errno == EINTR {
          continue
        } else {
          return
        }
      }
    }
  }

  private static func readBoundedData(from descriptor: Int32, limit: Int) -> Data? {
    var data = Data()
    var buffer = [UInt8](repeating: 0, count: 1024)
    while true {
      let count = buffer.withUnsafeMutableBytes { rawBuffer in
        Darwin.read(descriptor, rawBuffer.baseAddress, rawBuffer.count)
      }
      if count > 0 {
        if data.count + count > limit {
          return nil
        }
        data.append(contentsOf: buffer.prefix(count))
      } else if count == 0 {
        return data
      } else if errno == EINTR {
        continue
      } else {
        return nil
      }
    }
  }

  private static func parseHolder(from data: Data) -> InstallerAppInstanceLeaseHolder? {
    guard !data.isEmpty else { return nil }
    if let decoded = try? JSONDecoder().decode(InstallerAppInstanceLeaseHolder.self, from: data) {
      return decoded
    }
    let trimmed = String(decoding: data, as: UTF8.self)
      .trimmingCharacters(in: .whitespacesAndNewlines)
    guard let pid = pid_t(trimmed), pid > 0 else {
      return nil
    }
    return InstallerAppInstanceLeaseHolder(pid: pid)
  }

  private static func normalizePath(_ path: String) -> String {
    URL(fileURLWithPath: path).resolvingSymlinksInPath().standardizedFileURL.path
  }
}
