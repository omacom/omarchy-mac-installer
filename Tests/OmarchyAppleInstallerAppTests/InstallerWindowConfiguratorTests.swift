#if os(macOS)
  import AppKit
  import SwiftUI
  import XCTest
  @testable import OmarchyAppleInstallerApp

  @MainActor
  final class InstallerWindowConfiguratorTests: XCTestCase {
    private final class SpyWindowDelegate: NSObject, NSWindowDelegate {
      var shouldCloseResult = true
      var shouldCloseCalls = 0
      var didEndSheetCalls = 0
      var resizeCalls = 0
      var returnedResizeSize = NSSize(width: 820, height: 540)

      func windowShouldClose(_ sender: NSWindow) -> Bool {
        shouldCloseCalls += 1
        return shouldCloseResult
      }

      func windowDidEndSheet(_ notification: Notification) {
        didEndSheetCalls += 1
      }

      func windowWillResize(_ sender: NSWindow, to frameSize: NSSize) -> NSSize {
        resizeCalls += 1
        return returnedResizeSize
      }
    }

    private func makeTestWindow() -> NSWindow {
      let window = NSWindow(
        contentRect: NSRect(x: 0, y: 0, width: 760, height: 500),
        styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
        backing: .buffered,
        defer: false
      )
      window.isReleasedWhenClosed = false
      window.isRestorable = true
      return window
    }

    func testAttachAndApplyDisablesRestorationSetsBackgroundAndGuardsClose() {
      let window = makeTestWindow()
      defer { window.close() }

      var blockedCount = 0
      let controller = InstallerWindowFallbackController(onBlockedClose: {
        blockedCount += 1
      })

      controller.attach(to: window)
      controller.apply(dismissDisabled: true, backgroundColor: OmarchyTheme.windowNSColor)

      XCTAssertFalse(window.isRestorable)
      XCTAssertNil(window.restorationClass)
      XCTAssertEqual(window.backgroundColor, OmarchyTheme.windowNSColor)
      XCTAssertEqual(window.standardWindowButton(.closeButton)?.isEnabled, false)
      XCTAssertTrue(window.delegate === controller)

      XCTAssertFalse(controller.windowShouldClose(window))
      XCTAssertEqual(blockedCount, 1)

      controller.apply(dismissDisabled: false, backgroundColor: OmarchyTheme.windowNSColor)
      XCTAssertEqual(window.standardWindowButton(.closeButton)?.isEnabled, true)
      XCTAssertTrue(controller.windowShouldClose(window))
      XCTAssertEqual(blockedCount, 1)

      controller.detach()
    }

    func testForwardsPriorDelegateWhenDismissEnabledAndBlocksWhenDisabled() {
      let window = makeTestWindow()
      defer { window.close() }

      let prior = SpyWindowDelegate()
      window.delegate = prior

      var blockedCount = 0
      let controller = InstallerWindowFallbackController(onBlockedClose: {
        blockedCount += 1
      })

      controller.attach(to: window)
      controller.apply(dismissDisabled: true, backgroundColor: OmarchyTheme.windowNSColor)

      // Close is blocked before reaching the prior delegate.
      XCTAssertFalse(controller.windowShouldClose(window))
      XCTAssertEqual(blockedCount, 1)
      XCTAssertEqual(prior.shouldCloseCalls, 0)

      // Unrelated delegate selectors still forward to the prior delegate.
      XCTAssertTrue(controller.responds(to: #selector(NSWindowDelegate.windowWillResize(_:to:))))
      let forwarded =
        controller.forwardingTarget(for: #selector(NSWindowDelegate.windowWillResize(_:to:)))
        as? SpyWindowDelegate
      XCTAssertTrue(forwarded === prior)
      let resized = forwarded?.windowWillResize(window, to: NSSize(width: 900, height: 600))
      XCTAssertEqual(resized, prior.returnedResizeSize)
      XCTAssertEqual(prior.resizeCalls, 1)

      // Once dismiss is re-enabled, windowShouldClose delegates to the prior delegate.
      controller.apply(dismissDisabled: false, backgroundColor: OmarchyTheme.windowNSColor)
      prior.shouldCloseResult = false
      XCTAssertFalse(controller.windowShouldClose(window))
      XCTAssertEqual(prior.shouldCloseCalls, 1)
      XCTAssertEqual(blockedCount, 1)

      prior.shouldCloseResult = true
      XCTAssertTrue(controller.windowShouldClose(window))
      XCTAssertEqual(prior.shouldCloseCalls, 2)

      // Detaching restores the prior delegate.
      controller.detach()
      XCTAssertTrue(window.delegate === prior)
    }

    func testReattachingToSameWindowDoesNotWrapSelfOrLosePriorDelegate() {
      let window = makeTestWindow()
      defer { window.close() }

      let prior = SpyWindowDelegate()
      window.delegate = prior

      let controller = InstallerWindowFallbackController(onBlockedClose: {})
      controller.attach(to: window)
      controller.attach(to: window)
      controller.apply(dismissDisabled: false, backgroundColor: OmarchyTheme.windowNSColor)

      XCTAssertTrue(controller.windowShouldClose(window))
      XCTAssertEqual(prior.shouldCloseCalls, 1)

      controller.detach()
      XCTAssertTrue(window.delegate === prior)
    }

    func testMovingToNewWindowRestoresPreviousWindowDelegate() {
      let first = makeTestWindow()
      let second = makeTestWindow()
      defer {
        first.close()
        second.close()
      }

      let firstDelegate = SpyWindowDelegate()
      first.delegate = firstDelegate

      let controller = InstallerWindowFallbackController(onBlockedClose: {})
      controller.attach(to: first)
      XCTAssertTrue(first.delegate === controller)

      controller.attach(to: second)
      XCTAssertTrue(first.delegate === firstDelegate)
      XCTAssertTrue(second.delegate === controller)

      controller.detach()
      XCTAssertNil(second.delegate)
    }

    func testCloseButtonRemainsDisabledAfterSheetEndsWhileDismissDisabled() {
      let window = makeTestWindow()
      let sheet = NSWindow(
        contentRect: NSRect(x: 0, y: 0, width: 320, height: 200),
        styleMask: [.titled],
        backing: .buffered,
        defer: false
      )
      sheet.isReleasedWhenClosed = false
      defer {
        sheet.close()
        window.close()
      }

      let prior = SpyWindowDelegate()
      window.delegate = prior

      let controller = InstallerWindowFallbackController(onBlockedClose: {})
      controller.attach(to: window)
      controller.apply(dismissDisabled: false, backgroundColor: OmarchyTheme.windowNSColor)
      XCTAssertEqual(window.standardWindowButton(.closeButton)?.isEnabled, true)

      let sheetEnded = expectation(description: "Sheet ended")
      window.beginSheet(sheet) { _ in
        sheetEnded.fulfill()
      }
      RunLoop.main.run(until: Date().addingTimeInterval(0.05))
      XCTAssertTrue(window.attachedSheet === sheet)

      controller.apply(dismissDisabled: true, backgroundColor: OmarchyTheme.windowNSColor)

      window.endSheet(sheet)
      wait(for: [sheetEnded], timeout: 2.0)
      RunLoop.main.run(until: Date().addingTimeInterval(0.05))

      XCTAssertNil(window.attachedSheet)
      XCTAssertEqual(prior.didEndSheetCalls, 1)
      XCTAssertEqual(window.standardWindowButton(.closeButton)?.isEnabled, false)

      controller.apply(dismissDisabled: false, backgroundColor: OmarchyTheme.windowNSColor)
      XCTAssertEqual(window.standardWindowButton(.closeButton)?.isEnabled, true)

      controller.detach()
    }

    func testFallbackBridgeAttachesAndUpdatesWhenHostedInWindow() {
      let window = makeTestWindow()
      defer { window.close() }

      let prior = SpyWindowDelegate()
      window.delegate = prior

      let hostingView = NSHostingView(
        rootView: Color.clear
          .frame(width: 100, height: 100)
          .background(
            InstallerWindowFallbackBridge(
              dismissDisabled: true,
              backgroundColor: OmarchyTheme.windowNSColor
            )
          )
      )
      window.contentView = hostingView
      hostingView.layoutSubtreeIfNeeded()
      RunLoop.main.run(until: Date().addingTimeInterval(0.05))

      XCTAssertFalse(window.isRestorable)
      XCTAssertEqual(window.backgroundColor, OmarchyTheme.windowNSColor)
      XCTAssertEqual(window.standardWindowButton(.closeButton)?.isEnabled, false)
      XCTAssertTrue(window.delegate is InstallerWindowFallbackController)

      hostingView.rootView = Color.clear
        .frame(width: 100, height: 100)
        .background(
          InstallerWindowFallbackBridge(
            dismissDisabled: false,
            backgroundColor: OmarchyTheme.windowNSColor
          )
        )
      hostingView.layoutSubtreeIfNeeded()
      RunLoop.main.run(until: Date().addingTimeInterval(0.05))

      XCTAssertEqual(window.standardWindowButton(.closeButton)?.isEnabled, true)

      window.contentView = nil
      RunLoop.main.run(until: Date().addingTimeInterval(0.05))
      XCTAssertTrue(window.delegate === prior)
    }

    func testWindowNSColorResolvesLightAndDarkPalette() throws {
      let light = try XCTUnwrap(NSAppearance(named: .aqua))
      let dark = try XCTUnwrap(NSAppearance(named: .darkAqua))

      var resolvedLight: NSColor?
      light.performAsCurrentDrawingAppearance {
        resolvedLight = OmarchyTheme.windowNSColor.usingColorSpace(.sRGB)
      }

      var resolvedDark: NSColor?
      dark.performAsCurrentDrawingAppearance {
        resolvedDark = OmarchyTheme.windowNSColor.usingColorSpace(.sRGB)
      }

      let lightColor = try XCTUnwrap(resolvedLight)
      let darkColor = try XCTUnwrap(resolvedDark)
      XCTAssertEqual(lightColor.redComponent, CGFloat(0xE1) / 255, accuracy: 0.005)
      XCTAssertEqual(lightColor.greenComponent, CGFloat(0xE2) / 255, accuracy: 0.005)
      XCTAssertEqual(lightColor.blueComponent, CGFloat(0xE7) / 255, accuracy: 0.005)
      XCTAssertEqual(darkColor.redComponent, CGFloat(0x1A) / 255, accuracy: 0.005)
      XCTAssertEqual(darkColor.greenComponent, CGFloat(0x1B) / 255, accuracy: 0.005)
      XCTAssertEqual(darkColor.blueComponent, CGFloat(0x26) / 255, accuracy: 0.005)
    }
  }
#endif
