import AppKit
import SwiftUI

/// AppKit window configurator and close guard used on macOS 14 Sonoma where
/// SwiftUI's `windowDismissBehavior`, `containerBackground(..., for: .window)`,
/// and `restorationBehavior(.disabled)` scene modifiers are unavailable.
@MainActor
final class InstallerWindowFallbackController: NSObject, NSWindowDelegate {
  private weak var attachedWindow: NSWindow?
  nonisolated(unsafe) private weak var forwardedDelegate: (any NSWindowDelegate)?
  private let onBlockedClose: @MainActor () -> Void

  private(set) var isDismissDisabled = false

  init(onBlockedClose: @escaping @MainActor () -> Void = { NSSound.beep() }) {
    self.onBlockedClose = onBlockedClose
    super.init()
  }

  func attach(to window: NSWindow) {
    if attachedWindow !== window {
      detach()
      attachedWindow = window
    }

    if window.delegate !== self {
      forwardedDelegate = window.delegate
      window.delegate = self
    }

    window.isRestorable = false
    window.restorationClass = nil
  }

  func apply(dismissDisabled: Bool, backgroundColor: NSColor) {
    isDismissDisabled = dismissDisabled
    guard let window = attachedWindow else { return }

    window.isRestorable = false
    window.restorationClass = nil
    window.backgroundColor = backgroundColor
    if window.attachedSheet == nil {
      window.standardWindowButton(.closeButton)?.isEnabled = !dismissDisabled
    }
  }

  func detach() {
    guard let window = attachedWindow else { return }
    if window.delegate === self {
      window.delegate = forwardedDelegate
    }
    attachedWindow = nil
    forwardedDelegate = nil
  }

  func windowShouldClose(_ sender: NSWindow) -> Bool {
    if isDismissDisabled {
      onBlockedClose()
      return false
    }
    if let forwarded = forwardedDelegate,
      forwarded.responds(to: #selector(NSWindowDelegate.windowShouldClose(_:)))
    {
      return forwarded.windowShouldClose?(sender) ?? true
    }
    return true
  }

  func windowDidEndSheet(_ notification: Notification) {
    if let forwarded = forwardedDelegate,
      forwarded.responds(to: #selector(NSWindowDelegate.windowDidEndSheet(_:)))
    {
      forwarded.windowDidEndSheet?(notification)
    }
    guard let window = attachedWindow, window.attachedSheet == nil else { return }
    window.standardWindowButton(.closeButton)?.isEnabled = !isDismissDisabled
  }

  nonisolated override func responds(to aSelector: Selector!) -> Bool {
    if aSelector == #selector(NSWindowDelegate.windowShouldClose(_:))
      || aSelector == #selector(NSWindowDelegate.windowDidEndSheet(_:))
    {
      return true
    }
    if super.responds(to: aSelector) {
      return true
    }
    return forwardedDelegate?.responds(to: aSelector) ?? false
  }

  nonisolated override func forwardingTarget(for aSelector: Selector!) -> Any? {
    if aSelector != #selector(NSWindowDelegate.windowShouldClose(_:)),
      aSelector != #selector(NSWindowDelegate.windowDidEndSheet(_:)),
      let forwarded = forwardedDelegate,
      forwarded.responds(to: aSelector)
    {
      return forwarded
    }
    return super.forwardingTarget(for: aSelector)
  }
}

final class InstallerWindowFallbackView: NSView {
  var onWindowChange: (@MainActor (NSWindow?) -> Void)?

  override func viewDidMoveToWindow() {
    super.viewDidMoveToWindow()
    onWindowChange?(window)
  }
}

struct InstallerWindowFallbackBridge: NSViewRepresentable {
  let dismissDisabled: Bool
  let backgroundColor: NSColor

  func makeCoordinator() -> InstallerWindowFallbackController {
    InstallerWindowFallbackController()
  }

  func makeNSView(context: Context) -> InstallerWindowFallbackView {
    let view = InstallerWindowFallbackView(frame: .zero)
    let controller = context.coordinator
    view.onWindowChange = { [weak controller] window in
      guard let controller else { return }
      if let window {
        controller.attach(to: window)
        controller.apply(dismissDisabled: dismissDisabled, backgroundColor: backgroundColor)
      } else {
        controller.detach()
      }
    }
    return view
  }

  func updateNSView(_ nsView: InstallerWindowFallbackView, context: Context) {
    let controller = context.coordinator
    let dismissDisabled = self.dismissDisabled
    let backgroundColor = self.backgroundColor
    nsView.onWindowChange = { [weak controller] window in
      guard let controller else { return }
      if let window {
        controller.attach(to: window)
        controller.apply(dismissDisabled: dismissDisabled, backgroundColor: backgroundColor)
      } else {
        controller.detach()
      }
    }
    if let window = nsView.window {
      controller.attach(to: window)
      controller.apply(dismissDisabled: dismissDisabled, backgroundColor: backgroundColor)
    }
  }

  static func dismantleNSView(
    _ nsView: InstallerWindowFallbackView,
    coordinator: InstallerWindowFallbackController
  ) {
    nsView.onWindowChange = nil
    coordinator.detach()
  }
}
