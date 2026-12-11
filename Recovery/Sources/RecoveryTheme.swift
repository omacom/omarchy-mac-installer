import AppKit

private func atLeast(_ value: CGFloat, _ minimum: CGFloat) -> CGFloat {
  value > minimum ? value : minimum
}

/// Classic native bordered AppKit button with Tokyo Night Accent treatment
/// (`#7AA2F7` fill + dark `#151722` text in dark mode).
final class RecoveryPrimaryButton: NSButton {
  override var intrinsicContentSize: NSSize {
    let size = super.intrinsicContentSize
    return NSSize(
      width: atLeast(size.width + 24, 92), height: atLeast(size.height, OmarchyTheme.buttonHeight))
  }

  override var title: String {
    didSet { applyStyledTitle(title) }
  }

  init(title: String, target: AnyObject?, action: Selector?) {
    super.init(frame: .zero)
    self.target = target
    self.action = action
    bezelStyle = .rounded
    controlSize = .regular
    isBordered = true
    bezelColor = OmarchyTheme.accent
    translatesAutoresizingMaskIntoConstraints = false
    applyStyledTitle(title)
  }

  private func applyStyledTitle(_ text: String) {
    attributedTitle = NSAttributedString(
      string: text,
      attributes: [
        .font: OmarchyTheme.control,
        .foregroundColor: OmarchyTheme.accentText,
      ]
    )
  }

  required init?(coder: NSCoder) { fatalError("Use the programmatic initializer") }
}

/// The same classic native bordered button as RecoveryPrimaryButton, without
/// accent fill emphasis, so paired buttons match in shape, hover, and press state.
final class RecoverySecondaryButton: NSButton {
  override var intrinsicContentSize: NSSize {
    let size = super.intrinsicContentSize
    return NSSize(
      width: atLeast(size.width + 24, 92), height: atLeast(size.height, OmarchyTheme.buttonHeight))
  }

  init(title: String, target: AnyObject?, action: Selector?) {
    super.init(frame: .zero)
    self.title = title
    self.target = target
    self.action = action
    bezelStyle = .rounded
    controlSize = .regular
    isBordered = true
    translatesAutoresizingMaskIntoConstraints = false
  }

  required init?(coder: NSCoder) { fatalError("Use the programmatic initializer") }
}

final class RecoveryTextButton: NSButton {
  override var intrinsicContentSize: NSSize {
    let size = super.intrinsicContentSize
    return NSSize(width: size.width + 24, height: atLeast(size.height, OmarchyTheme.buttonHeight))
  }

  init(title: String, target: AnyObject?, action: Selector?) {
    super.init(frame: .zero)
    self.title = title
    self.target = target
    self.action = action
    font = OmarchyTheme.control
    contentTintColor = OmarchyTheme.secondaryText
    isBordered = false
    translatesAutoresizingMaskIntoConstraints = false
    heightAnchor.constraint(equalToConstant: OmarchyTheme.buttonHeight).isActive = true
  }

  required init?(coder: NSCoder) { fatalError("Use the programmatic initializer") }
}
