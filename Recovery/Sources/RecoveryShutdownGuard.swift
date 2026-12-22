import Darwin
import Foundation

/// Ensures an armed `.IAPhysicalMedia` stub has both `SystemVersion.plist`
/// hidden and APFS `VolBootable` cleared before shutdown so the next cold boot
/// enters paired 1TR instead of being claimed as a normal macOS volume.
enum RecoveryShutdownGuard {
  struct Failure: Error, LocalizedError {
    let message: String
    var errorDescription: String? { message }
  }

  private static func regularFilePresence(at url: URL) throws -> Bool {
    var st = stat()
    if lstat(url.path, &st) == 0 {
      guard (st.st_mode & S_IFMT) == S_IFREG else {
        throw Failure(
          message: "Expected a regular stub metadata file at \(url.lastPathComponent).")
      }
      return true
    }
    if errno == ENOENT {
      return false
    }
    throw Failure(
      message: "Cannot inspect stub metadata file \(url.lastPathComponent) (errno \(errno)).")
  }

  static func prepareInitialRecoveryBeforeShutdown(
    volume: URL,
    getBootable: (URL) -> Bool?,
    remountWritable: (URL) throws -> Void,
    hideForInitialRecovery: (URL) throws -> Void
  ) throws {
    let markerPresent = try regularFilePresence(
      at: volume.appendingPathComponent(".IAPhysicalMedia"))
    guard markerPresent else { return }
    let core = volume.appendingPathComponent("System/Library/CoreServices", isDirectory: true)
    let visibleVersionPresent = try regularFilePresence(
      at: core.appendingPathComponent("SystemVersion.plist"))
    let hiddenVersionPresent = try regularFilePresence(
      at: core.appendingPathComponent("SystemVersion-disabled.plist"))
    let bootable = getBootable(volume)
    if visibleVersionPresent || !hiddenVersionPresent || bootable != false {
      try remountWritable(volume)
      try hideForInitialRecovery(volume)
    }
  }
}
