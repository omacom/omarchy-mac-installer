import Darwin
import Foundation
import RecoveryAuthorization

/// The stub needs its version visible during native Startup Disk authorization,
/// then hidden again for the initial Finish Installation Recovery handoff.
/// Keep APFS `VolBootable` in lockstep with `SystemVersion.plist` so Boot
/// Picker never claims an armed `.IAPhysicalMedia` stub as a normal macOS volume.
public enum RecoveryVersionMetadata {
  public static func setVolumeBootable(system: URL, bootable: Bool) throws {
    guard omarchy_recovery_set_apfs_volume_bootable(system.path, bootable ? 1 : 0) == 0 else {
      throw AccountSetupFailure(
        "Could not update the stub volume’s bootable flag (errno \(errno)).")
    }
  }

  /// Symlink-safe regular-file presence check. Returns `false` only on `ENOENT`;
  /// throws on symlinks, non-regular files, or indeterminate `lstat` errors.
  public static func regularFilePresence(at url: URL) throws -> Bool {
    var st = stat()
    if lstat(url.path, &st) == 0 {
      guard (st.st_mode & S_IFMT) == S_IFREG else {
        throw AccountSetupFailure(
          "Expected a regular stub metadata file at \(url.lastPathComponent).")
      }
      return true
    }
    if errno == ENOENT {
      return false
    }
    throw AccountSetupFailure(
      "Cannot inspect stub metadata file \(url.lastPathComponent) (errno \(errno)).")
  }

  public static func reconcileVolumeBootable(
    system: URL,
    allowStartupDiskHandoff: Bool = false
  ) throws {
    try reconcileVolumeBootable(
      system: system,
      allowStartupDiskHandoff: allowStartupDiskHandoff,
      setBootable: setVolumeBootable)
  }

  static func reconcileVolumeBootable(
    system: URL,
    allowStartupDiskHandoff: Bool = false,
    setBootable: (URL, Bool) throws -> Void = setVolumeBootable
  ) throws {
    let markerPresent = try regularFilePresence(
      at: system.appendingPathComponent(".IAPhysicalMedia"))
    let core = system.appendingPathComponent("System/Library/CoreServices", isDirectory: true)
    let visibleVersion = try regularFilePresence(
      at: core.appendingPathComponent("SystemVersion.plist"))
    let hiddenVersion = try regularFilePresence(
      at: core.appendingPathComponent("SystemVersion-disabled.plist"))
    guard visibleVersion != hiddenVersion else {
      throw AccountSetupFailure(
        "The stub volume’s macOS version metadata is missing or conflicting.")
    }
    if markerPresent && hiddenVersion {
      try setBootable(system, false)
    } else if !markerPresent && visibleVersion {
      try setBootable(system, true)
    } else if allowStartupDiskHandoff && markerPresent && visibleVersion {
      // Deferred account setup calls `prepareStartupDiskHandoff` (SystemVersion.plist
      // visible + VolBootable = true while `.IAPhysicalMedia` stays armed). Restore that
      // exact state so retries are never blocked; RecoveryShutdownGuard still hides
      // SystemVersion.plist and clears VolBootable before any shutdown.
      try setBootable(system, true)
    } else {
      throw AccountSetupFailure(
        "The stub volume’s launcher and version metadata are inconsistent.")
    }
  }

  public static func validate(_ data: Data) throws {
    guard
      let value = try PropertyListSerialization.propertyList(from: data, format: nil)
        as? [String: Any],
      value["ProductName"] as? String == "macOS",
      let version = value["ProductVersion"] as? String, !version.isEmpty,
      let build = value["ProductBuildVersion"] as? String, !build.isEmpty
    else { throw AccountSetupFailure("The stub is missing valid macOS version metadata.") }
  }

  public static func showForStartupDisk(system: URL, updateBootable: Bool = true) throws {
    try showForStartupDisk(
      system: system, read: RecoveryAccountInstaller.protectedRead,
      setBootable: setVolumeBootable, updateBootable: updateBootable)
  }

  static func showForStartupDisk(
    system: URL,
    read: (URL, Int) throws -> Data = RecoveryAccountInstaller.protectedRead,
    setBootable: (URL, Bool) throws -> Void = setVolumeBootable,
    updateBootable: Bool = true
  ) throws {
    try setVisible(
      true, system: system, read: read, setBootable: setBootable, updateBootable: updateBootable)
  }

  public static func hideForInitialRecovery(system: URL) throws {
    try hideForInitialRecovery(
      system: system, read: RecoveryAccountInstaller.protectedRead,
      setBootable: setVolumeBootable)
  }

  static func hideForInitialRecovery(
    system: URL, read: (URL, Int) throws -> Data,
    setBootable: (URL, Bool) throws -> Void = setVolumeBootable
  ) throws {
    guard try regularFilePresence(at: system.appendingPathComponent(".IAPhysicalMedia"))
    else { return }
    try setVisible(false, system: system, read: read, setBootable: setBootable)
  }

  /// Finish the re-armed handoff only after native account ownership is verified.
  /// The caller snapshots every affected file, then passes the returned
  /// relocations to transaction.commit() to preserve moved metadata flags.
  @discardableResult
  public static func finishAccountSetup(
    system: URL, installationPending: Bool = false
  ) throws -> [String: URL] {
    try finishAccountSetup(
      system: system, installationPending: installationPending,
      read: RecoveryAccountInstaller.protectedRead,
      setBootable: setVolumeBootable)
  }

  @discardableResult
  static func finishAccountSetup(
    system: URL, installationPending: Bool = false, read: (URL, Int) throws -> Data,
    setBootable: (URL, Bool) throws -> Void = setVolumeBootable
  ) throws -> [String: URL] {
    // Enrollment owns these files until its receipt is durable. Account ownership
    // can finish first without disarming the launcher needed to retry enrollment.
    guard !installationPending else { return [:] }
    var relocated = [String: URL]()
    let fm = FileManager.default
    let marker = system.appendingPathComponent(".IAPhysicalMedia")
    let disabled = system.appendingPathComponent("IAPhysicalMedia-disabled.plist")
    let receipt = system.appendingPathComponent("Aurora/Recovery/State/installation.json")
    var updated: Data?
    if fm.fileExists(atPath: receipt.path) {
      let bytes = try read(receipt, 65536)
      guard var value = try JSONSerialization.jsonObject(with: bytes) as? [String: Any],
        value["status"] as? String == "installed"
      else { throw AccountSetupFailure("The completed installation receipt is invalid.") }
      if value["recoveryAccountDeferred"] as? Bool == true {
        value["recoveryAccountDeferred"] = false
        updated = try JSONSerialization.data(
          withJSONObject: value, options: [.prettyPrinted, .sortedKeys])
      }
    }
    if try regularFilePresence(at: marker) {
      let bytes = try read(marker, 65536)
      guard
        let launch = try PropertyListSerialization.propertyList(from: bytes, format: nil)
          as? [String: Any], launch["AppName"] as? String == "Omarchy Installer.app"
      else { throw AccountSetupFailure("The Recovery launcher belongs to another application.") }
      if !fm.fileExists(atPath: disabled.path) {
        relocated[marker.standardizedFileURL.path] = disabled
      }
      try RecoveryFileTransaction.write(bytes, to: disabled)
      try fm.removeItem(at: marker)
      try RecoveryFileTransaction.flushDirectory(system)
    }
    let core = system.appendingPathComponent("System/Library/CoreServices")
    let hidden = core.appendingPathComponent("SystemVersion-disabled.plist")
    if fm.fileExists(atPath: hidden.path) {
      relocated[hidden.standardizedFileURL.path] = core.appendingPathComponent(
        "SystemVersion.plist")
    }
    try setVisible(
      true, system: system, read: read, setBootable: setBootable, updateBootable: false)
    if let updated { try RecoveryFileTransaction.write(updated, to: receipt) }
    // Enable APFS VolBootable only after `.IAPhysicalMedia` is removed and the receipt is durable.
    try setBootable(system, true)
    return relocated
  }

  private static func setVisible(
    _ visible: Bool, system: URL,
    read: (URL, Int) throws -> Data = RecoveryAccountInstaller.protectedRead,
    setBootable: (URL, Bool) throws -> Void = setVolumeBootable,
    updateBootable: Bool = true
  ) throws {
    let core = system.appendingPathComponent("System/Library/CoreServices", isDirectory: true)
    let enabled = core.appendingPathComponent("SystemVersion.plist")
    let disabled = core.appendingPathComponent("SystemVersion-disabled.plist")
    let target = visible ? enabled : disabled
    let source = visible ? disabled : enabled
    let fm = FileManager.default
    if fm.fileExists(atPath: target.path) {
      try validate(read(target, 65536))
      guard !fm.fileExists(atPath: source.path) else {
        throw AccountSetupFailure(
          "The stub has conflicting macOS version metadata. Both files were preserved.")
      }
      if updateBootable {
        try setBootable(system, visible)
      }
      return
    }
    let bytes = try read(source, 65536)
    try validate(bytes)
    try fm.moveItem(at: source, to: target)
    guard try read(target, 65536) == bytes else {
      throw AccountSetupFailure("The stub version metadata did not verify.")
    }
    if updateBootable {
      try setBootable(system, visible)
    }
  }
}
