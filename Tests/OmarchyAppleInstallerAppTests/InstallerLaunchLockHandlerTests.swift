#if os(macOS)
  import Foundation
  import OmarchyAppleInstallerTrustCore
  import XCTest

  @testable import OmarchyAppleInstallerApp

  @MainActor
  final class InstallerLaunchLockHandlerTests: XCTestCase {
    private let packagedExecutable =
      "/Applications/Omarchy Installer.app/Contents/MacOS/OmarchyAppleInstallerApp"
    private let simulatorExecutable =
      "/Users/tester/omarchy-mac-installer/.build/debug/OmarchyAppleInstallerApp"
    private let lockFileURL = URL(
      fileURLWithPath: "/Users/tester/Library/Caches/org.omarchy.installer/instance.lock")

    func testSuccessfulAcquireReturnsLeaseWithoutAlertOrTermination() throws {
      let tempLock = try temporaryLockFile()
      var alerts: [InstallerLaunchAlert] = []
      var logged: [String] = []
      var terminated = false

      let handler = InstallerLaunchLockHandler(
        appName: "Omarchy Installer",
        currentProcess: .init(
          pid: 200,
          executablePath: packagedExecutable,
          bundleIdentifier: "org.omarchy.installer",
          isSimulation: false
        ),
        defaultLockFileURL: { tempLock },
        acquireLease: { try InstallerAppInstanceLease.acquire(at: $0) },
        resolveHolder: { _ in
          XCTFail("resolveHolder should not be called on successful acquire")
          return nil
        },
        activateHolder: { _ in
          XCTFail("activateHolder should not be called on successful acquire")
          return false
        },
        presentAlert: { alerts.append($0) },
        logError: { logged.append($0) },
        terminate: { terminated = true }
      )

      let lease = handler.acquireOrHandleFailure()
      defer { lease?.release() }

      XCTAssertNotNil(lease)
      XCTAssertTrue(alerts.isEmpty)
      XCTAssertTrue(logged.isEmpty)
      XCTAssertFalse(terminated)
    }

    func testAlreadyRunningWithMatchingRegularAppActivatesWithoutAlert() {
      let running = InstallerRunningInstance(
        pid: 101,
        executablePath: packagedExecutable,
        bundleIdentifier: "org.omarchy.installer",
        isRegularApp: true,
        isSimulation: false
      )
      var activated: [InstallerRunningInstance] = []
      var alerts: [InstallerLaunchAlert] = []
      var logged: [String] = []
      var terminated = false

      let handler = makeHandler(
        acquireError: .alreadyRunning,
        holder: running,
        activateResult: true,
        onActivate: { activated.append($0) },
        onAlert: { alerts.append($0) },
        onLog: { logged.append($0) },
        onTerminate: { terminated = true }
      )

      XCTAssertNil(handler.acquireOrHandleFailure())
      XCTAssertEqual(activated, [running])
      XCTAssertTrue(alerts.isEmpty)
      XCTAssertEqual(logged.count, 1)
      XCTAssertTrue(logged[0].contains("alreadyRunning"))
      XCTAssertTrue(terminated)
    }

    func testAlreadyRunningWithFailedActivationShowsAlertWithPathAndPID() {
      let running = InstallerRunningInstance(
        pid: 101,
        executablePath: packagedExecutable,
        bundleIdentifier: "org.omarchy.installer",
        isRegularApp: true,
        isSimulation: false
      )
      var activated: [InstallerRunningInstance] = []
      var alerts: [InstallerLaunchAlert] = []
      var terminated = false

      let handler = makeHandler(
        acquireError: .alreadyRunning,
        holder: running,
        activateResult: false,
        onActivate: { activated.append($0) },
        onAlert: { alerts.append($0) },
        onLog: { _ in },
        onTerminate: { terminated = true }
      )

      XCTAssertNil(handler.acquireOrHandleFailure())
      XCTAssertEqual(activated, [running])
      XCTAssertEqual(alerts.count, 1)
      XCTAssertEqual(alerts[0].title, "Omarchy Installer is already running")
      XCTAssertEqual(alerts[0].style, .warning)
      XCTAssertTrue(alerts[0].message.contains(packagedExecutable))
      XCTAssertTrue(alerts[0].message.contains("PID 101"))
      XCTAssertTrue(terminated)
    }

    func testAlreadyRunningWithBareSimulatorHolderShowsAlertInsteadOfActivating() {
      // Even when a bare debug simulator promotes itself to .regular, a packaged
      // launch must not silently activate that different build/mode.
      let simulator = InstallerRunningInstance(
        pid: 4321,
        executablePath: simulatorExecutable,
        bundleIdentifier: nil,
        isRegularApp: true,
        isSimulation: true
      )
      var activated = false
      var alerts: [InstallerLaunchAlert] = []
      var terminated = false

      let handler = makeHandler(
        acquireError: .alreadyRunning,
        holder: simulator,
        activateResult: true,
        onActivate: { _ in activated = true },
        onAlert: { alerts.append($0) },
        onLog: { _ in },
        onTerminate: { terminated = true }
      )

      XCTAssertNil(handler.acquireOrHandleFailure())
      XCTAssertFalse(activated)
      XCTAssertEqual(alerts.count, 1)
      XCTAssertEqual(alerts[0].title, "Omarchy Installer is already running")
      XCTAssertTrue(alerts[0].message.contains("simulation"))
      XCTAssertTrue(alerts[0].message.contains(simulatorExecutable))
      XCTAssertTrue(alerts[0].message.contains("PID 4321"))
      XCTAssertTrue(terminated)
    }

    func testAlreadyRunningWithHeadlessOrNonRegularHolderShowsAlertWithPathAndPID() {
      let headless = InstallerRunningInstance(
        pid: 3333,
        executablePath: packagedExecutable,
        bundleIdentifier: "org.omarchy.installer",
        isRegularApp: false,
        isSimulation: false
      )
      var activated = false
      var alerts: [InstallerLaunchAlert] = []
      var terminated = false

      let handler = makeHandler(
        acquireError: .alreadyRunning,
        holder: headless,
        activateResult: true,
        onActivate: { _ in activated = true },
        onAlert: { alerts.append($0) },
        onLog: { _ in },
        onTerminate: { terminated = true }
      )

      XCTAssertNil(handler.acquireOrHandleFailure())
      XCTAssertFalse(activated)
      XCTAssertEqual(alerts.count, 1)
      XCTAssertTrue(alerts[0].message.contains(packagedExecutable))
      XCTAssertTrue(alerts[0].message.contains("PID 3333"))
      XCTAssertTrue(terminated)
    }

    func testAlreadyRunningIgnoresSelfPIDAndFallsBackToGenericAlert() {
      let selfHolder = InstallerRunningInstance(
        pid: 200,
        executablePath: packagedExecutable,
        bundleIdentifier: "org.omarchy.installer",
        isRegularApp: true,
        isSimulation: false
      )
      var activated = false
      var alerts: [InstallerLaunchAlert] = []
      var terminated = false

      let handler = makeHandler(
        currentPID: 200,
        acquireError: .alreadyRunning,
        holder: selfHolder,
        activateResult: true,
        onActivate: { _ in activated = true },
        onAlert: { alerts.append($0) },
        onLog: { _ in },
        onTerminate: { terminated = true }
      )

      XCTAssertNil(handler.acquireOrHandleFailure())
      XCTAssertFalse(activated)
      XCTAssertEqual(alerts.count, 1)
      XCTAssertFalse(alerts[0].message.contains("PID 200"))
      XCTAssertTrue(alerts[0].message.contains(lockFileURL.path))
      XCTAssertTrue(terminated)
    }

    func testAlreadyRunningWithDifferentPackagedCopyShowsAlertWithPathAndPID() {
      let otherCopy = InstallerRunningInstance(
        pid: 5555,
        executablePath:
          "/Users/tester/Downloads/Omarchy Installer.app/Contents/MacOS/OmarchyAppleInstallerApp",
        bundleIdentifier: "org.omarchy.installer",
        isRegularApp: true,
        isSimulation: false
      )
      var activated = false
      var alerts: [InstallerLaunchAlert] = []
      var terminated = false

      let handler = makeHandler(
        acquireError: .alreadyRunning,
        holder: otherCopy,
        activateResult: true,
        onActivate: { _ in activated = true },
        onAlert: { alerts.append($0) },
        onLog: { _ in },
        onTerminate: { terminated = true }
      )

      XCTAssertNil(handler.acquireOrHandleFailure())
      XCTAssertFalse(activated)
      XCTAssertEqual(alerts.count, 1)
      XCTAssertTrue(alerts[0].message.contains("/Users/tester/Downloads/Omarchy Installer.app"))
      XCTAssertTrue(alerts[0].message.contains("PID 5555"))
      XCTAssertTrue(terminated)
    }

    func testAlreadyRunningWithPIDOnlyHolderShowsAlertWithPID() {
      let pidOnly = InstallerRunningInstance(
        pid: 6161,
        executablePath: nil,
        bundleIdentifier: nil,
        isRegularApp: false,
        isSimulation: false
      )
      var activated = false
      var alerts: [InstallerLaunchAlert] = []
      var terminated = false

      let handler = makeHandler(
        acquireError: .alreadyRunning,
        holder: pidOnly,
        activateResult: true,
        onActivate: { _ in activated = true },
        onAlert: { alerts.append($0) },
        onLog: { _ in },
        onTerminate: { terminated = true }
      )

      XCTAssertNil(handler.acquireOrHandleFailure())
      XCTAssertFalse(activated)
      XCTAssertEqual(alerts.count, 1)
      XCTAssertTrue(alerts[0].message.contains("PID 6161"))
      XCTAssertTrue(terminated)
    }

    func testAlreadyRunningWithUnknownHolderShowsGenericAlert() {
      var activated = false
      var alerts: [InstallerLaunchAlert] = []
      var terminated = false

      let handler = makeHandler(
        acquireError: .alreadyRunning,
        holder: nil,
        activateResult: true,
        onActivate: { _ in activated = true },
        onAlert: { alerts.append($0) },
        onLog: { _ in },
        onTerminate: { terminated = true }
      )

      XCTAssertNil(handler.acquireOrHandleFailure())
      XCTAssertFalse(activated)
      XCTAssertEqual(alerts.count, 1)
      XCTAssertEqual(alerts[0].title, "Omarchy Installer is already running")
      XCTAssertEqual(alerts[0].style, .warning)
      XCTAssertTrue(alerts[0].message.contains(lockFileURL.path))
      XCTAssertTrue(terminated)
    }

    func testUnsafeLockPathFromAcquireShowsStartupFailureAlertAndLogs() {
      var resolved = false
      var alerts: [InstallerLaunchAlert] = []
      var logged: [String] = []
      var terminated = false

      let handler = InstallerLaunchLockHandler(
        appName: "Omarchy Installer",
        currentProcess: .init(
          pid: 200,
          executablePath: packagedExecutable,
          bundleIdentifier: "org.omarchy.installer",
          isSimulation: false
        ),
        defaultLockFileURL: { self.lockFileURL },
        acquireLease: { _ in throw InstallerAppInstanceLeaseError.unsafeLockPath },
        resolveHolder: { _ in
          resolved = true
          return nil
        },
        activateHolder: { _ in false },
        presentAlert: { alerts.append($0) },
        logError: { logged.append($0) },
        terminate: { terminated = true }
      )

      XCTAssertNil(handler.acquireOrHandleFailure())
      XCTAssertFalse(resolved)
      XCTAssertEqual(alerts.count, 1)
      XCTAssertEqual(alerts[0].title, "Omarchy Installer couldn’t start")
      XCTAssertEqual(alerts[0].style, .critical)
      XCTAssertTrue(alerts[0].message.contains(lockFileURL.path))
      XCTAssertTrue(alerts[0].message.contains("safe"))
      XCTAssertEqual(logged.count, 1)
      XCTAssertTrue(logged[0].contains("unsafeLockPath"))
      XCTAssertTrue(terminated)
    }

    func testUnsafeLockPathFromDefaultURLResolutionShowsStartupFailureAlert() {
      var alerts: [InstallerLaunchAlert] = []
      var logged: [String] = []
      var terminated = false

      let handler = InstallerLaunchLockHandler(
        appName: "Omarchy Installer",
        currentProcess: .init(
          pid: 200,
          executablePath: packagedExecutable,
          bundleIdentifier: "org.omarchy.installer",
          isSimulation: false
        ),
        defaultLockFileURL: { throw InstallerAppInstanceLeaseError.unsafeLockPath },
        acquireLease: { _ in
          XCTFail("acquireLease should not run when defaultLockFileURL fails")
          throw InstallerAppInstanceLeaseError.systemCallFailed
        },
        resolveHolder: { _ in nil },
        activateHolder: { _ in false },
        presentAlert: { alerts.append($0) },
        logError: { logged.append($0) },
        terminate: { terminated = true }
      )

      XCTAssertNil(handler.acquireOrHandleFailure())
      XCTAssertEqual(alerts.count, 1)
      XCTAssertEqual(alerts[0].title, "Omarchy Installer couldn’t start")
      XCTAssertEqual(alerts[0].style, .critical)
      XCTAssertTrue(alerts[0].message.contains("Caches"))
      XCTAssertEqual(logged.count, 1)
      XCTAssertTrue(terminated)
    }

    func testSystemCallFailedShowsStartupFailureAlertAndLogs() {
      var alerts: [InstallerLaunchAlert] = []
      var logged: [String] = []
      var terminated = false

      let handler = makeHandler(
        acquireError: .systemCallFailed,
        holder: nil,
        activateResult: false,
        onActivate: { _ in XCTFail("activateHolder should not run on systemCallFailed") },
        onAlert: { alerts.append($0) },
        onLog: { logged.append($0) },
        onTerminate: { terminated = true }
      )

      XCTAssertNil(handler.acquireOrHandleFailure())
      XCTAssertEqual(alerts.count, 1)
      XCTAssertEqual(alerts[0].title, "Omarchy Installer couldn’t start")
      XCTAssertEqual(alerts[0].style, .critical)
      XCTAssertTrue(alerts[0].message.contains(lockFileURL.path))
      XCTAssertTrue(alerts[0].message.contains("open or lock"))
      XCTAssertEqual(logged.count, 1)
      XCTAssertTrue(logged[0].contains("systemCallFailed"))
      XCTAssertTrue(terminated)
    }

    func testRealContendedLockFileSurfacesSimulatorHolderMetadataInAlert() throws {
      let tempLock = try temporaryLockFile()
      let simulatorHolder = InstallerAppInstanceLeaseHolder(
        pid: 6543,
        executablePath: simulatorExecutable,
        bundleIdentifier: nil,
        isSimulation: true
      )
      let existingLease = try InstallerAppInstanceLease.acquire(
        at: tempLock,
        holder: simulatorHolder
      )
      defer { existingLease.release() }

      var alerts: [InstallerLaunchAlert] = []
      var terminated = false

      let handler = InstallerLaunchLockHandler(
        appName: "Omarchy Installer",
        currentProcess: .init(
          pid: 9876,
          executablePath: packagedExecutable,
          bundleIdentifier: "org.omarchy.installer",
          isSimulation: false
        ),
        defaultLockFileURL: { tempLock },
        acquireLease: { try InstallerAppInstanceLease.acquire(at: $0) },
        resolveHolder: { lockFile in
          guard
            let live = InstallerAppInstanceLease.readLiveHolder(
              at: lockFile,
              currentPID: 9876,
              executablePathForPID: { pid in
                pid == 6543 ? self.simulatorExecutable : nil
              }
            )
          else {
            return nil
          }
          return InstallerRunningInstance(
            pid: live.pid,
            executablePath: live.executablePath,
            bundleIdentifier: live.bundleIdentifier,
            isRegularApp: true,
            isSimulation: live.isSimulation
          )
        },
        activateHolder: { _ in
          XCTFail("Different simulator build should not be silently activated")
          return true
        },
        presentAlert: { alerts.append($0) },
        logError: { _ in },
        terminate: { terminated = true }
      )

      XCTAssertNil(handler.acquireOrHandleFailure())
      XCTAssertEqual(alerts.count, 1)
      XCTAssertTrue(alerts[0].message.contains(simulatorExecutable))
      XCTAssertTrue(alerts[0].message.contains("PID 6543"))
      XCTAssertTrue(terminated)
    }

    func testWindowRestorerDeminiaturizesAndOrdersFrontMinimizedWindow() {
      var events: [String] = []
      var appHidden = true
      let window = FakeRestorableWindow(
        id: "main",
        isStandardAppWindow: true,
        isVisible: false,
        isMiniaturized: true,
        onEvent: { events.append($0) }
      )
      let restorer = InstallerWindowRestorer(
        isAppHidden: { appHidden },
        unhideApp: {
          appHidden = false
          events.append("unhide")
        },
        activateApp: { events.append("activate") },
        windows: { [window] }
      )

      XCTAssertTrue(restorer.restoreMinimizedWindowsIfNeeded())
      XCTAssertFalse(appHidden)
      XCTAssertTrue(window.isVisible)
      XCTAssertFalse(window.isMiniaturized)
      XCTAssertEqual(events, ["unhide", "main:deminiaturize", "main:makeKeyAndOrderFront"])
    }

    func testWindowRestorerDoesNotDeminiaturizeAuxiliaryWindowWhenMainWindowIsVisible() {
      var events: [String] = []
      let mainWindow = FakeRestorableWindow(
        id: "main",
        isStandardAppWindow: true,
        isVisible: true,
        isMiniaturized: false,
        onEvent: { events.append($0) }
      )
      let auxiliaryWindow = FakeRestorableWindow(
        id: "aux",
        isStandardAppWindow: true,
        isVisible: false,
        isMiniaturized: true,
        onEvent: { events.append($0) }
      )
      let restorer = InstallerWindowRestorer(
        isAppHidden: { false },
        unhideApp: { events.append("unhide") },
        activateApp: { events.append("activate") },
        windows: { [mainWindow, auxiliaryWindow] }
      )

      XCTAssertFalse(restorer.restoreMinimizedWindowsIfNeeded())
      XCTAssertTrue(auxiliaryWindow.isMiniaturized)
      XCTAssertTrue(events.isEmpty)

      XCTAssertTrue(restorer.revealApplication())
      XCTAssertTrue(auxiliaryWindow.isMiniaturized)
      XCTAssertEqual(events, ["activate", "main:makeKeyAndOrderFront"])
    }

    func testWindowRestorerIgnoresNonStandardVisibleWindowWhenRestoringMinimizedWindow() {
      var events: [String] = []
      let overlayWindow = FakeRestorableWindow(
        id: "overlay",
        isStandardAppWindow: false,
        isVisible: true,
        isMiniaturized: false,
        onEvent: { events.append($0) }
      )
      let mainWindow = FakeRestorableWindow(
        id: "main",
        isStandardAppWindow: true,
        isVisible: false,
        isMiniaturized: true,
        onEvent: { events.append($0) }
      )
      let restorer = InstallerWindowRestorer(
        isAppHidden: { false },
        unhideApp: { events.append("unhide") },
        activateApp: { events.append("activate") },
        windows: { [overlayWindow, mainWindow] }
      )

      XCTAssertTrue(restorer.restoreMinimizedWindowsIfNeeded())
      XCTAssertTrue(mainWindow.isVisible)
      XCTAssertFalse(mainWindow.isMiniaturized)
      XCTAssertEqual(events, ["main:deminiaturize", "main:makeKeyAndOrderFront"])
    }

    func testActivateRunningHolderPostsScopedRevealNotificationOnlyOnSuccess() {
      let holder = InstallerRunningInstance(
        pid: 101,
        executablePath: packagedExecutable,
        bundleIdentifier: "org.omarchy.installer",
        isRegularApp: true,
        isSimulation: false
      )
      var posted: [(Notification.Name, String)] = []

      let succeeded = InstallerLaunchLockHandler.activateRunningHolder(
        holder,
        currentPID: 200,
        uid: 501,
        activateApplication: { pid in
          XCTAssertEqual(pid, 101)
          return true
        },
        postRevealNotification: { name, object in
          posted.append((name, object))
        }
      )

      XCTAssertTrue(succeeded)
      XCTAssertEqual(posted.count, 1)
      XCTAssertEqual(posted[0].0, InstallerLaunchLockHandler.revealRunningInstanceNotification)
      XCTAssertEqual(posted[0].1, "501:101")

      posted.removeAll()
      let failedActivation = InstallerLaunchLockHandler.activateRunningHolder(
        holder,
        currentPID: 200,
        uid: 501,
        activateApplication: { _ in false },
        postRevealNotification: { name, object in
          posted.append((name, object))
        }
      )
      XCTAssertFalse(failedActivation)
      XCTAssertTrue(posted.isEmpty)

      let selfActivation = InstallerLaunchLockHandler.activateRunningHolder(
        holder,
        currentPID: 101,
        uid: 501,
        activateApplication: { _ in
          XCTFail("activateApplication must not run for currentPID")
          return true
        },
        postRevealNotification: { name, object in
          posted.append((name, object))
        }
      )
      XCTAssertFalse(selfActivation)
      XCTAssertTrue(posted.isEmpty)
    }

    func testRevealNotificationScopingIgnoresOtherPIDAndRestoresAlreadyActiveMinimizedHolder()
      throws
    {
      let tempLock = try temporaryLockFile()
      let center = InMemoryRevealNotificationCenter()
      var events: [String] = []
      let mainWindow = FakeRestorableWindow(
        id: "main",
        isStandardAppWindow: true,
        isVisible: false,
        isMiniaturized: true,
        onEvent: { events.append($0) }
      )
      let restorer = InstallerWindowRestorer(
        isAppHidden: { false },
        unhideApp: { events.append("unhide") },
        activateApp: { events.append("activate") },
        windows: { [mainWindow] }
      )

      let coordinator = InstallerActiveInstanceCoordinator(
        windowRestorer: restorer,
        notificationCenter: center.transport,
        uid: 501,
        pid: 101
      )
      defer { coordinator.release() }

      let primaryHandler = InstallerLaunchLockHandler(
        appName: "Omarchy Installer",
        currentProcess: .init(
          pid: 101,
          executablePath: packagedExecutable,
          bundleIdentifier: "org.omarchy.installer",
          isSimulation: false
        ),
        defaultLockFileURL: { tempLock },
        acquireLease: { try InstallerAppInstanceLease.acquire(at: $0) },
        resolveHolder: { _ in nil },
        activateHolder: { _ in false },
        presentAlert: { _ in XCTFail("Primary launch should not alert") },
        logError: { _ in XCTFail("Primary launch should not log error") },
        terminate: { XCTFail("Primary launch should not terminate") }
      )
      coordinator.start(using: primaryHandler)
      XCTAssertNotNil(coordinator.instanceLease)
      XCTAssertTrue(coordinator.isObservingRevealNotifications)

      // Notifications for a different PID or UID must be ignored.
      center.post(
        name: InstallerLaunchLockHandler.revealRunningInstanceNotification,
        object: InstallerLaunchLockHandler.revealNotificationObject(uid: 501, pid: 999)
      )
      center.post(
        name: InstallerLaunchLockHandler.revealRunningInstanceNotification,
        object: InstallerLaunchLockHandler.revealNotificationObject(uid: 502, pid: 101)
      )
      XCTAssertTrue(mainWindow.isMiniaturized)
      XCTAssertTrue(events.isEmpty)

      // Simulate a duplicate launch while the holder is ALREADY the active app
      // (so applicationDidBecomeActive does not fire): the reveal notification
      // restores the minimized window and brings it to front.
      let holder = InstallerRunningInstance(
        pid: 101,
        executablePath: packagedExecutable,
        bundleIdentifier: "org.omarchy.installer",
        isRegularApp: true,
        isSimulation: false
      )
      var alerts: [InstallerLaunchAlert] = []
      var terminated = false
      let duplicateHandler = InstallerLaunchLockHandler(
        appName: "Omarchy Installer",
        currentProcess: .init(
          pid: 200,
          executablePath: packagedExecutable,
          bundleIdentifier: "org.omarchy.installer",
          isSimulation: false
        ),
        defaultLockFileURL: { tempLock },
        acquireLease: { _ in throw InstallerAppInstanceLeaseError.alreadyRunning },
        resolveHolder: { _ in holder },
        activateHolder: { candidate in
          InstallerLaunchLockHandler.activateRunningHolder(
            candidate,
            currentPID: 200,
            uid: 501,
            activateApplication: { _ in true },
            postRevealNotification: center.transport.post
          )
        },
        presentAlert: { alerts.append($0) },
        logError: { _ in },
        terminate: { terminated = true }
      )

      XCTAssertNil(duplicateHandler.acquireOrHandleFailure())
      XCTAssertTrue(alerts.isEmpty)
      XCTAssertTrue(terminated)
      XCTAssertFalse(mainWindow.isMiniaturized)
      XCTAssertTrue(mainWindow.isVisible)
      XCTAssertEqual(events, ["activate", "main:deminiaturize", "main:makeKeyAndOrderFront"])
    }

    func testCoordinatorHandlesReopenAndDidBecomeActiveWhenHoldingLease() throws {
      let tempLock = try temporaryLockFile()
      let center = InMemoryRevealNotificationCenter()
      var events: [String] = []
      let mainWindow = FakeRestorableWindow(
        id: "main",
        isStandardAppWindow: true,
        isVisible: false,
        isMiniaturized: true,
        onEvent: { events.append($0) }
      )
      let restorer = InstallerWindowRestorer(
        isAppHidden: { false },
        unhideApp: { events.append("unhide") },
        activateApp: { events.append("activate") },
        windows: { [mainWindow] }
      )

      let coordinator = InstallerActiveInstanceCoordinator(
        windowRestorer: restorer,
        notificationCenter: center.transport,
        uid: 501,
        pid: 101
      )
      defer { coordinator.release() }

      let primaryHandler = InstallerLaunchLockHandler(
        appName: "Omarchy Installer",
        currentProcess: .init(
          pid: 101,
          executablePath: packagedExecutable,
          bundleIdentifier: "org.omarchy.installer",
          isSimulation: false
        ),
        defaultLockFileURL: { tempLock },
        acquireLease: { try InstallerAppInstanceLease.acquire(at: $0) },
        resolveHolder: { _ in nil },
        activateHolder: { _ in false },
        presentAlert: { _ in },
        logError: { _ in },
        terminate: {}
      )
      coordinator.start(using: primaryHandler)

      // AppKit passes hasVisibleWindows == true even when all windows are
      // minimized to the Dock, so reopen must still deminiaturize the window.
      XCTAssertTrue(coordinator.handleReopen(hasVisibleWindows: true))
      XCTAssertFalse(mainWindow.isMiniaturized)
      XCTAssertTrue(mainWindow.isVisible)
      XCTAssertEqual(events, ["main:deminiaturize", "main:makeKeyAndOrderFront"])

      // Once a standard window is visible and unminimized, reopen is a no-op.
      events.removeAll()
      XCTAssertTrue(coordinator.handleReopen(hasVisibleWindows: true))
      XCTAssertFalse(mainWindow.isMiniaturized)
      XCTAssertTrue(mainWindow.isVisible)
      XCTAssertTrue(events.isEmpty)

      mainWindow.isVisible = false
      mainWindow.isMiniaturized = true

      XCTAssertTrue(coordinator.handleReopen(hasVisibleWindows: false))
      XCTAssertFalse(mainWindow.isMiniaturized)
      XCTAssertTrue(mainWindow.isVisible)
      XCTAssertEqual(events, ["main:deminiaturize", "main:makeKeyAndOrderFront"])

      events.removeAll()
      mainWindow.isVisible = false
      mainWindow.isMiniaturized = true

      coordinator.handleDidBecomeActive()
      XCTAssertFalse(mainWindow.isMiniaturized)
      XCTAssertTrue(mainWindow.isVisible)
      XCTAssertEqual(events, ["main:deminiaturize", "main:makeKeyAndOrderFront"])
    }

    func testCoordinatorTearsDownObserverOnReleaseAndSkipsRegistrationOnFailedAcquire() throws {
      let tempLock = try temporaryLockFile()
      let center = InMemoryRevealNotificationCenter()
      var events: [String] = []
      let mainWindow = FakeRestorableWindow(
        id: "main",
        isStandardAppWindow: true,
        isVisible: false,
        isMiniaturized: true,
        onEvent: { events.append($0) }
      )
      let restorer = InstallerWindowRestorer(
        isAppHidden: { false },
        unhideApp: { events.append("unhide") },
        activateApp: { events.append("activate") },
        windows: { [mainWindow] }
      )

      let failedCoordinator = InstallerActiveInstanceCoordinator(
        windowRestorer: restorer,
        notificationCenter: center.transport,
        uid: 501,
        pid: 202
      )
      let failingHandler = makeHandler(
        currentPID: 202,
        acquireError: .alreadyRunning,
        holder: nil,
        activateResult: false,
        onActivate: { _ in },
        onAlert: { _ in },
        onLog: { _ in },
        onTerminate: {}
      )
      failedCoordinator.start(using: failingHandler)
      XCTAssertNil(failedCoordinator.instanceLease)
      XCTAssertFalse(failedCoordinator.isObservingRevealNotifications)
      XCTAssertEqual(center.activeObserverCount, 0)

      let coordinator = InstallerActiveInstanceCoordinator(
        windowRestorer: restorer,
        notificationCenter: center.transport,
        uid: 501,
        pid: 101
      )
      let acquiringHandler = InstallerLaunchLockHandler(
        appName: "Omarchy Installer",
        currentProcess: .init(
          pid: 101,
          executablePath: packagedExecutable,
          bundleIdentifier: "org.omarchy.installer",
          isSimulation: false
        ),
        defaultLockFileURL: { tempLock },
        acquireLease: { try InstallerAppInstanceLease.acquire(at: $0) },
        resolveHolder: { _ in nil },
        activateHolder: { _ in false },
        presentAlert: { _ in },
        logError: { _ in },
        terminate: {}
      )
      coordinator.start(using: acquiringHandler)
      XCTAssertNotNil(coordinator.instanceLease)
      XCTAssertTrue(coordinator.isObservingRevealNotifications)
      XCTAssertEqual(center.activeObserverCount, 1)

      coordinator.release()
      XCTAssertNil(coordinator.instanceLease)
      XCTAssertFalse(coordinator.isObservingRevealNotifications)
      XCTAssertEqual(center.activeObserverCount, 0)
      XCTAssertEqual(center.removedObserverCount, 1)

      // Idempotent second release does not double-remove observers.
      coordinator.release()
      XCTAssertEqual(center.removedObserverCount, 1)

      // Notifications arriving after release must not trigger window restoration.
      center.post(
        name: InstallerLaunchLockHandler.revealRunningInstanceNotification,
        object: InstallerLaunchLockHandler.revealNotificationObject(uid: 501, pid: 101)
      )
      XCTAssertTrue(mainWindow.isMiniaturized)
      XCTAssertTrue(events.isEmpty)

      // The released lock file can immediately be re-acquired.
      let reacquired = try InstallerAppInstanceLease.acquire(at: tempLock)
      reacquired.release()
    }

    @MainActor
    private final class FakeRestorableWindow: InstallerRestorableWindow {
      let id: String
      let isStandardAppWindow: Bool
      var isVisible: Bool
      var isMiniaturized: Bool
      private let onEvent: (String) -> Void

      init(
        id: String,
        isStandardAppWindow: Bool,
        isVisible: Bool,
        isMiniaturized: Bool,
        onEvent: @escaping (String) -> Void
      ) {
        self.id = id
        self.isStandardAppWindow = isStandardAppWindow
        self.isVisible = isVisible
        self.isMiniaturized = isMiniaturized
        self.onEvent = onEvent
      }

      func deminiaturize(_ sender: Any?) {
        isMiniaturized = false
        isVisible = true
        onEvent("\(id):deminiaturize")
      }

      func makeKeyAndOrderFront(_ sender: Any?) {
        isVisible = true
        onEvent("\(id):makeKeyAndOrderFront")
      }
    }

    @MainActor
    private final class InMemoryRevealNotificationCenter {
      private final class Registration {
        let name: Notification.Name
        let object: String
        let handler: @MainActor () -> Void

        init(
          name: Notification.Name,
          object: String,
          handler: @escaping @MainActor () -> Void
        ) {
          self.name = name
          self.object = object
          self.handler = handler
        }
      }

      private var registrations: [ObjectIdentifier: Registration] = [:]
      private(set) var removedObserverCount = 0

      var activeObserverCount: Int {
        registrations.count
      }

      var transport: InstallerRevealNotificationCenter {
        InstallerRevealNotificationCenter(
          post: { [weak self] name, object in
            self?.post(name: name, object: object)
          },
          addObserver: { [weak self] name, object, handler in
            let registration = Registration(name: name, object: object, handler: handler)
            self?.registrations[ObjectIdentifier(registration)] = registration
            return registration
          },
          removeObserver: { [weak self] observer in
            let id = ObjectIdentifier(observer)
            if self?.registrations.removeValue(forKey: id) != nil {
              self?.removedObserverCount += 1
            }
          }
        )
      }

      func post(name: Notification.Name, object: String) {
        let matching = registrations.values.filter { $0.name == name && $0.object == object }
        for registration in matching {
          registration.handler()
        }
      }
    }

    private func makeHandler(
      currentPID: pid_t = 200,
      acquireError: InstallerAppInstanceLeaseError,
      holder: InstallerRunningInstance?,
      activateResult: Bool,
      onActivate: @escaping (InstallerRunningInstance) -> Void,
      onAlert: @escaping (InstallerLaunchAlert) -> Void,
      onLog: @escaping (String) -> Void,
      onTerminate: @escaping () -> Void
    ) -> InstallerLaunchLockHandler {
      InstallerLaunchLockHandler(
        appName: "Omarchy Installer",
        currentProcess: .init(
          pid: currentPID,
          executablePath: packagedExecutable,
          bundleIdentifier: "org.omarchy.installer",
          isSimulation: false
        ),
        defaultLockFileURL: { self.lockFileURL },
        acquireLease: { _ in throw acquireError },
        resolveHolder: { _ in holder },
        activateHolder: { candidate in
          onActivate(candidate)
          return activateResult
        },
        presentAlert: onAlert,
        logError: onLog,
        terminate: onTerminate
      )
    }

    private func temporaryLockFile() throws -> URL {
      let directory = FileManager.default.temporaryDirectory
        .appendingPathComponent(UUID().uuidString, isDirectory: true)
      try FileManager.default.createDirectory(
        at: directory,
        withIntermediateDirectories: false,
        attributes: [.posixPermissions: 0o700]
      )
      addTeardownBlock {
        try? FileManager.default.removeItem(at: directory)
      }
      return directory.appendingPathComponent("instance.lock", isDirectory: false)
    }
  }
#endif
