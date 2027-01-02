import AppKit
import Darwin
import Foundation
import OmarchyAppleInstallerTrustCore

struct InstallerRunningInstance: Equatable, Sendable {
  let pid: pid_t
  let executablePath: String?
  let bundleIdentifier: String?
  let isRegularApp: Bool
  let isSimulation: Bool

  init(
    pid: pid_t,
    executablePath: String? = nil,
    bundleIdentifier: String? = nil,
    isRegularApp: Bool,
    isSimulation: Bool = false
  ) {
    self.pid = pid
    self.executablePath = executablePath
    self.bundleIdentifier = bundleIdentifier
    self.isRegularApp = isRegularApp
    self.isSimulation = isSimulation
  }
}

struct InstallerLaunchAlert: Equatable, Sendable {
  enum Style: Equatable, Sendable {
    case warning
    case critical
  }

  let title: String
  let message: String
  let style: Style
}

/// Coordinates single-instance lock acquisition at app launch and ensures a
/// duplicate or failed launch either brings a matching running window forward
/// or presents a clear modal alert before terminating.
@MainActor
struct InstallerLaunchLockHandler {
  static let revealRunningInstanceNotification = Notification.Name(
    "\(InstallerProductIdentity.appIdentifier).revealRunningInstance"
  )

  nonisolated static func revealNotificationObject(
    uid: uid_t = Darwin.getuid(),
    pid: pid_t
  ) -> String {
    "\(uid):\(pid)"
  }

  struct CurrentProcess: Equatable, Sendable {
    let pid: pid_t
    let executablePath: String?
    let bundleIdentifier: String?
    let isSimulation: Bool

    static func live() -> Self {
      let holder = InstallerAppInstanceLease.currentProcessHolder()
      return Self(
        pid: holder.pid,
        executablePath: holder.executablePath,
        bundleIdentifier: holder.bundleIdentifier,
        isSimulation: holder.isSimulation
      )
    }
  }

  let appName: String
  let currentProcess: CurrentProcess
  let defaultLockFileURL: () throws -> URL
  let acquireLease: (URL) throws -> InstallerAppInstanceLease
  let resolveHolder: (URL) -> InstallerRunningInstance?
  let activateHolder: (InstallerRunningInstance) -> Bool
  let presentAlert: (InstallerLaunchAlert) -> Void
  let logError: (String) -> Void
  let terminate: () -> Void

  static func live() -> Self {
    let current = CurrentProcess.live()
    return Self(
      appName: InstallerProductIdentity.appName,
      currentProcess: current,
      defaultLockFileURL: InstallerAppInstanceLease.defaultLockFileURL,
      acquireLease: InstallerAppInstanceLease.acquire(at:),
      resolveHolder: { lockFile in
        liveResolveHolder(at: lockFile, currentProcess: current)
      },
      activateHolder: { holder in
        liveActivateHolder(holder, currentPID: current.pid)
      },
      presentAlert: livePresentAlert(_:),
      logError: { message in
        fputs("\(message)\n", stderr)
      },
      terminate: {
        NSApplication.shared.terminate(nil)
      }
    )
  }

  @discardableResult
  func acquireOrHandleFailure() -> InstallerAppInstanceLease? {
    let lockFile: URL
    do {
      lockFile = try defaultLockFileURL()
    } catch {
      handleFailure(error, lockFile: nil)
      return nil
    }

    do {
      return try acquireLease(lockFile)
    } catch {
      handleFailure(error, lockFile: lockFile)
      return nil
    }
  }

  func shouldActivate(_ holder: InstallerRunningInstance) -> Bool {
    guard holder.pid > 0, holder.pid != currentProcess.pid else {
      return false
    }
    guard holder.isRegularApp else {
      return false
    }
    guard holder.isSimulation == currentProcess.isSimulation else {
      return false
    }
    if let currentPath = Self.normalizedPath(currentProcess.executablePath),
      let holderPath = Self.normalizedPath(holder.executablePath)
    {
      return currentPath == holderPath
    }
    if let currentBundleID = Self.nonEmpty(currentProcess.bundleIdentifier),
      let holderBundleID = Self.nonEmpty(holder.bundleIdentifier)
    {
      return currentBundleID == holderBundleID
    }
    return false
  }

  private func handleFailure(_ error: Error, lockFile: URL?) {
    logError("\(appName) refused a duplicate or unsafe launch: \(error)")

    if let leaseError = error as? InstallerAppInstanceLeaseError {
      switch leaseError {
      case .alreadyRunning:
        let holder =
          lockFile
          .flatMap { resolveHolder($0) }
          .flatMap { $0.pid > 0 && $0.pid != currentProcess.pid ? $0 : nil }

        if let holder, shouldActivate(holder), activateHolder(holder) {
          terminate()
          return
        }

        presentAlert(Self.alreadyRunningAlert(appName: appName, holder: holder, lockFile: lockFile))
        terminate()
        return

      case .unsafeLockPath:
        presentAlert(Self.unsafeLockPathAlert(appName: appName, lockFile: lockFile))
        terminate()
        return

      case .systemCallFailed:
        presentAlert(Self.systemCallFailedAlert(appName: appName, lockFile: lockFile))
        terminate()
        return
      }
    }

    presentAlert(Self.systemCallFailedAlert(appName: appName, lockFile: lockFile))
    terminate()
  }

  static func alreadyRunningAlert(
    appName: String,
    holder: InstallerRunningInstance?,
    lockFile: URL?
  ) -> InstallerLaunchAlert {
    let title = "\(appName) is already running"
    let message: String
    if let holder {
      if let path = nonEmpty(holder.executablePath) {
        if holder.isSimulation {
          message =
            "Another \(appName) simulation is already running and holding the installer lock:\n\n\(path) (PID \(holder.pid))\n\nQuit that instance before opening \(appName) again."
        } else {
          message =
            "Another instance of \(appName) is already running:\n\n\(path) (PID \(holder.pid))\n\nQuit that instance before opening \(appName) again."
        }
      } else {
        message =
          "Another instance of \(appName) is already running (PID \(holder.pid)).\n\nQuit that instance before opening \(appName) again."
      }
    } else if let lockPath = nonEmpty(lockFile?.path) {
      message =
        "Another instance of \(appName) is already running and holding the installer lock (\(lockPath)).\n\nQuit the running instance before opening \(appName) again."
    } else {
      message =
        "Another instance of \(appName) is already running.\n\nQuit the running instance before opening \(appName) again."
    }
    return InstallerLaunchAlert(title: title, message: message, style: .warning)
  }

  static func unsafeLockPathAlert(appName: String, lockFile: URL?) -> InstallerLaunchAlert {
    let title = "\(appName) couldn’t start"
    let message: String
    if let lockPath = nonEmpty(lockFile?.path) {
      message =
        "The installer lock path (\(lockPath)) isn’t safe to use because its directory or file has unexpected ownership, permissions, or a symbolic link.\n\nFix or remove the unsafe path, then try opening \(appName) again."
    } else {
      message =
        "The installer couldn’t determine a safe lock path in your user Caches folder.\n\nCheck your user Library/Caches permissions, then try opening \(appName) again."
    }
    return InstallerLaunchAlert(title: title, message: message, style: .critical)
  }

  static func systemCallFailedAlert(appName: String, lockFile: URL?) -> InstallerLaunchAlert {
    let title = "\(appName) couldn’t start"
    let message: String
    if let lockPath = nonEmpty(lockFile?.path) {
      message =
        "macOS couldn’t open or lock the installer lock file (\(lockPath)).\n\nCheck permissions and available disk space, then try opening \(appName) again."
    } else {
      message =
        "macOS couldn’t open or lock the installer lock file.\n\nCheck permissions and available disk space, then try opening \(appName) again."
    }
    return InstallerLaunchAlert(title: title, message: message, style: .critical)
  }

  private static func liveResolveHolder(
    at lockFile: URL,
    currentProcess: CurrentProcess
  ) -> InstallerRunningInstance? {
    if let recorded = InstallerAppInstanceLease.readLiveHolder(
      at: lockFile,
      currentPID: currentProcess.pid
    ) {
      let application = NSRunningApplication(processIdentifier: recorded.pid)
      let isRegularApp =
        application != nil
        && application?.isTerminated == false
        && application?.activationPolicy == .regular
      return InstallerRunningInstance(
        pid: recorded.pid,
        executablePath: recorded.executablePath ?? application?.executableURL?.path,
        bundleIdentifier: recorded.bundleIdentifier ?? application?.bundleIdentifier,
        isRegularApp: isRegularApp,
        isSimulation: recorded.isSimulation
      )
    }

    var bundleIdentifiers: [String] = []
    if let currentBundleID = nonEmpty(currentProcess.bundleIdentifier) {
      bundleIdentifiers.append(currentBundleID)
    }
    if !bundleIdentifiers.contains(InstallerProductIdentity.appIdentifier) {
      bundleIdentifiers.append(InstallerProductIdentity.appIdentifier)
    }

    let candidates = bundleIdentifiers.flatMap { bundleID in
      NSRunningApplication.runningApplications(withBundleIdentifier: bundleID)
    }.filter { application in
      application.processIdentifier > 0
        && application.processIdentifier != currentProcess.pid
        && !application.isTerminated
    }

    let currentPath = normalizedPath(currentProcess.executablePath)
    let preferred =
      candidates.first(where: { application in
        application.activationPolicy == .regular
          && currentPath != nil
          && normalizedPath(
            InstallerAppInstanceLease.executablePath(for: application.processIdentifier)
              ?? application.executableURL?.path
          ) == currentPath
      })
      ?? candidates.first(where: { $0.activationPolicy == .regular })
      ?? candidates.first

    guard let application = preferred else {
      return nil
    }
    let executablePath =
      InstallerAppInstanceLease.executablePath(for: application.processIdentifier)
      ?? application.executableURL?.path
    return InstallerRunningInstance(
      pid: application.processIdentifier,
      executablePath: executablePath,
      bundleIdentifier: application.bundleIdentifier,
      isRegularApp: application.activationPolicy == .regular,
      isSimulation: false
    )
  }

  static func activateRunningHolder(
    _ holder: InstallerRunningInstance,
    currentPID: pid_t,
    uid: uid_t = Darwin.getuid(),
    activateApplication: (pid_t) -> Bool,
    postRevealNotification: (Notification.Name, String) -> Void
  ) -> Bool {
    guard holder.pid > 0, holder.pid != currentPID, holder.isRegularApp else {
      return false
    }
    guard activateApplication(holder.pid) else {
      return false
    }
    postRevealNotification(
      revealRunningInstanceNotification,
      revealNotificationObject(uid: uid, pid: holder.pid)
    )
    return true
  }

  private static func liveActivateHolder(
    _ holder: InstallerRunningInstance,
    currentPID: pid_t
  ) -> Bool {
    activateRunningHolder(
      holder,
      currentPID: currentPID,
      activateApplication: { pid in
        guard let application = NSRunningApplication(processIdentifier: pid),
          !application.isTerminated,
          application.activationPolicy == .regular
        else {
          return false
        }
        if application.isHidden {
          _ = application.unhide()
        }
        NSApplication.shared.yieldActivation(to: application)
        return application.activate(options: [.activateAllWindows])
      },
      postRevealNotification: InstallerRevealNotificationCenter.live().post
    )
  }

  private static func livePresentAlert(_ alertSpec: InstallerLaunchAlert) {
    if NSApplication.shared.activationPolicy() != .regular {
      _ = NSApplication.shared.setActivationPolicy(.regular)
    }
    NSApplication.shared.activate()
    let alert = NSAlert()
    alert.alertStyle = alertSpec.style == .critical ? .critical : .warning
    alert.messageText = alertSpec.title
    alert.informativeText = alertSpec.message
    alert.addButton(withTitle: "OK")
    _ = alert.runModal()
  }

  private static func nonEmpty(_ value: String?) -> String? {
    guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty
    else {
      return nil
    }
    return trimmed
  }

  private static func normalizedPath(_ path: String?) -> String? {
    guard let path = nonEmpty(path) else { return nil }
    return URL(fileURLWithPath: path).resolvingSymlinksInPath().standardizedFileURL.path
  }
}
