import AppKit
import Darwin
import Foundation
import OmarchyAppleInstallerTrustCore

@MainActor
protocol InstallerRestorableWindow: AnyObject {
  var isStandardAppWindow: Bool { get }
  var isVisible: Bool { get }
  var isMiniaturized: Bool { get }
  func deminiaturize(_ sender: Any?)
  func makeKeyAndOrderFront(_ sender: Any?)
}

extension NSWindow: InstallerRestorableWindow {
  var isStandardAppWindow: Bool {
    sheetParent == nil && !isExcludedFromWindowsMenu && !(self is NSPanel) && level == .normal
  }
}

/// Restores minimized standard installer windows when the running application
/// is reopened, becomes active, or receives a cross-process reveal request.
@MainActor
struct InstallerWindowRestorer {
  let isAppHidden: () -> Bool
  let unhideApp: () -> Void
  let activateApp: () -> Void
  let windows: () -> [any InstallerRestorableWindow]

  static func live() -> Self {
    Self(
      isAppHidden: { NSApplication.shared.isHidden },
      unhideApp: { NSApplication.shared.unhide(nil) },
      activateApp: { NSApplication.shared.activate() },
      windows: { NSApplication.shared.windows }
    )
  }

  /// Unhides the app if hidden and, when no standard app window is currently
  /// visible and unminimized, deminiaturizes minimized standard windows and
  /// brings them forward.
  ///
  /// Returns `true` if at least one minimized window was restored.
  @discardableResult
  func restoreMinimizedWindowsIfNeeded() -> Bool {
    if isAppHidden() {
      unhideApp()
    }

    let standardWindows = windows().filter(\.isStandardAppWindow)
    let hasVisibleUnminimizedWindow = standardWindows.contains {
      $0.isVisible && !$0.isMiniaturized
    }
    guard !hasVisibleUnminimizedWindow else {
      return false
    }

    let minimizedWindows = standardWindows.filter(\.isMiniaturized)
    guard !minimizedWindows.isEmpty else {
      return false
    }

    for window in minimizedWindows {
      window.deminiaturize(nil)
      window.makeKeyAndOrderFront(nil)
    }
    return true
  }

  /// Handles an explicit reveal request from a duplicate launch attempt:
  /// unhides the app if needed, activates the application, restores minimized
  /// standard windows when no standard window is visible, and brings the
  /// window forward.
  @discardableResult
  func revealApplication() -> Bool {
    if isAppHidden() {
      unhideApp()
    }

    let standardWindows = windows().filter(\.isStandardAppWindow)
    let visibleWindows = standardWindows.filter { $0.isVisible && !$0.isMiniaturized }

    if let frontWindow = visibleWindows.first {
      activateApp()
      frontWindow.makeKeyAndOrderFront(nil)
      return true
    }

    let minimizedWindows = standardWindows.filter(\.isMiniaturized)
    activateApp()
    guard !minimizedWindows.isEmpty else {
      return false
    }

    for window in minimizedWindows {
      window.deminiaturize(nil)
      window.makeKeyAndOrderFront(nil)
    }
    return true
  }
}

/// Injectable transport for cross-process reveal notifications backed by
/// `DistributedNotificationCenter` in production.
@MainActor
struct InstallerRevealNotificationCenter {
  let post: (Notification.Name, String) -> Void
  let addObserver: (Notification.Name, String, @escaping @MainActor () -> Void) -> AnyObject
  let removeObserver: (AnyObject) -> Void

  static func live(
    center: DistributedNotificationCenter = .default()
  ) -> Self {
    Self(
      post: { name, object in
        center.postNotificationName(
          name,
          object: object,
          userInfo: nil,
          deliverImmediately: true
        )
      },
      addObserver: { name, object, handler in
        center.addObserver(forName: name, object: object, queue: .main) { notification in
          guard (notification.object as? String) == object else { return }
          MainActor.assumeIsolated {
            handler()
          }
        }
      },
      removeObserver: { observer in
        center.removeObserver(observer)
      }
    )
  }
}

/// Owns the running instance's lock lease, reveal-notification observer, and
/// minimized-window restoration across activation paths.
@MainActor
final class InstallerActiveInstanceCoordinator {
  private let windowRestorer: InstallerWindowRestorer
  private let notificationCenter: InstallerRevealNotificationCenter
  private let uid: uid_t
  private let pid: pid_t

  private(set) var instanceLease: InstallerAppInstanceLease?
  private var revealObserverToken: AnyObject?

  var isObservingRevealNotifications: Bool {
    revealObserverToken != nil
  }

  init(
    windowRestorer: InstallerWindowRestorer = .live(),
    notificationCenter: InstallerRevealNotificationCenter = .live(),
    uid: uid_t = Darwin.getuid(),
    pid: pid_t = Darwin.getpid()
  ) {
    self.windowRestorer = windowRestorer
    self.notificationCenter = notificationCenter
    self.uid = uid
    self.pid = pid
  }

  func start(using handler: InstallerLaunchLockHandler = .live()) {
    guard instanceLease == nil else { return }
    guard let lease = handler.acquireOrHandleFailure() else {
      return
    }
    instanceLease = lease
    let expectedObject = InstallerLaunchLockHandler.revealNotificationObject(uid: uid, pid: pid)
    revealObserverToken = notificationCenter.addObserver(
      InstallerLaunchLockHandler.revealRunningInstanceNotification,
      expectedObject
    ) { [weak self] in
      self?.windowRestorer.revealApplication()
    }
  }

  func release() {
    if let token = revealObserverToken {
      notificationCenter.removeObserver(token)
      revealObserverToken = nil
    }
    instanceLease?.release()
    instanceLease = nil
  }

  /// Restores minimized standard windows on Dock reopen regardless of AppKit's
  /// `hasVisibleWindows` flag, which AppKit reports as `true` even when every
  /// window is miniaturized in the Dock.
  @discardableResult
  func handleReopen(hasVisibleWindows _: Bool) -> Bool {
    if instanceLease != nil {
      windowRestorer.restoreMinimizedWindowsIfNeeded()
    }
    return true
  }

  func handleDidBecomeActive() {
    guard instanceLease != nil else { return }
    windowRestorer.restoreMinimizedWindowsIfNeeded()
  }
}
