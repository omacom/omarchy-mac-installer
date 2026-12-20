import AppKit

private func atLeast(_ value: CGFloat, _ minimum: CGFloat) -> CGFloat {
  value > minimum ? value : minimum
}

/// Forwards AppKit cell highlight transitions (mouse-down/drag/up, Space,
/// Return) back to RecoveryButton so borderless layer-backed buttons show press
/// feedback reliably.
private final class RecoveryButtonCell: NSButtonCell {
  override var isHighlighted: Bool {
    didSet {
      (controlView as? RecoveryButton)?.updateVisualState()
    }
  }

  override func highlight(
    _ flag: Bool, withFrame cellFrame: NSRect, in controlView: NSView
  ) {
    super.highlight(flag, withFrame: cellFrame, in: controlView)
    (controlView as? RecoveryButton)?.updateVisualState(highlighted: flag)
  }
}

/// Draws keyboard focus around the full rounded Recovery button rather than
/// AppKit's fixed-height standard push bezel.
class RecoveryButton: NSButton {
  let isCompact: Bool

  init(compact: Bool) {
    self.isCompact = compact
    super.init(frame: .zero)
    cell = RecoveryButtonCell()
    setButtonType(.momentaryChange)
  }

  required init?(coder: NSCoder) { fatalError("Use the programmatic initializer") }

  var buttonCornerRadius: CGFloat {
    isCompact ? OmarchyTheme.compactButtonRadius : OmarchyTheme.buttonRadius
  }

  override var focusRingMaskBounds: NSRect { bounds }

  override func drawFocusRingMask() {
    let radius = buttonCornerRadius
    NSBezierPath(
      roundedRect: bounds, xRadius: radius, yRadius: radius
    ).fill()
  }

  override var isEnabled: Bool {
    didSet { updateVisualState() }
  }

  override func highlight(_ flag: Bool) {
    super.highlight(flag)
    updateVisualState(highlighted: flag)
  }

  func updateVisualState(highlighted: Bool? = nil) {
    let pressed = highlighted ?? (isHighlighted || (cell?.isHighlighted == true))
    if !isEnabled {
      alphaValue = 0.45
    } else if pressed {
      alphaValue = 0.82
    } else {
      alphaValue = 1.0
    }
  }
}

/// Prominent rounded Tokyo Night Accent button (`184 × 44 pt` on main Recovery
/// screens, or `104 × 34 pt` in compact modal sheets).
final class RecoveryPrimaryButton: RecoveryButton {
  private var minimumWidth: CGFloat { isCompact ? 104 : 184 }
  private var horizontalPadding: CGFloat { isCompact ? 32 : 48 }
  private var buttonHeight: CGFloat {
    isCompact ? OmarchyTheme.compactButtonHeight : OmarchyTheme.buttonHeight
  }
  private var labelFont: NSFont {
    isCompact ? OmarchyTheme.compactButton : OmarchyTheme.button
  }

  override var intrinsicContentSize: NSSize {
    let size = super.intrinsicContentSize
    return NSSize(
      width: atLeast(size.width + horizontalPadding, minimumWidth),
      height: atLeast(size.height, buttonHeight))
  }

  override var title: String {
    didSet { applyStyledTitle(title) }
  }

  init(title: String, target: AnyObject?, action: Selector?, compact: Bool = false) {
    super.init(compact: compact)
    self.target = target
    self.action = action
    isBordered = false
    wantsLayer = true
    layer?.backgroundColor = OmarchyTheme.darkCGColor(OmarchyTheme.accent)
    layer?.cornerRadius = buttonCornerRadius
    translatesAutoresizingMaskIntoConstraints = false
    heightAnchor.constraint(equalToConstant: buttonHeight).isActive = true
    applyStyledTitle(title)
    updateVisualState()
  }

  private func applyStyledTitle(_ text: String) {
    attributedTitle = NSAttributedString(
      string: text,
      attributes: [
        .font: labelFont,
        .foregroundColor: OmarchyTheme.accentText,
      ]
    )
  }

  required init?(coder: NSCoder) { fatalError("Use the programmatic initializer") }
}

/// Secondary rounded Recovery button matching RecoveryPrimaryButton's sizing
/// with card fill and separator border.
final class RecoverySecondaryButton: RecoveryButton {
  private var minimumWidth: CGFloat { isCompact ? 104 : 184 }
  private var horizontalPadding: CGFloat { isCompact ? 32 : 48 }
  private var buttonHeight: CGFloat {
    isCompact ? OmarchyTheme.compactButtonHeight : OmarchyTheme.buttonHeight
  }
  private var labelFont: NSFont {
    isCompact ? OmarchyTheme.compactButton : OmarchyTheme.button
  }

  override var intrinsicContentSize: NSSize {
    let size = super.intrinsicContentSize
    return NSSize(
      width: atLeast(size.width + horizontalPadding, minimumWidth),
      height: atLeast(size.height, buttonHeight))
  }

  override var title: String {
    didSet { applyStyledTitle(title) }
  }

  init(title: String, target: AnyObject?, action: Selector?, compact: Bool = false) {
    super.init(compact: compact)
    self.target = target
    self.action = action
    isBordered = false
    wantsLayer = true
    layer?.backgroundColor = OmarchyTheme.darkCGColor(OmarchyTheme.card)
    layer?.borderColor = OmarchyTheme.darkCGColor(OmarchyTheme.separator)
    layer?.borderWidth = 1
    layer?.cornerRadius = buttonCornerRadius
    translatesAutoresizingMaskIntoConstraints = false
    heightAnchor.constraint(equalToConstant: buttonHeight).isActive = true
    applyStyledTitle(title)
    updateVisualState()
  }

  private func applyStyledTitle(_ text: String) {
    attributedTitle = NSAttributedString(
      string: text,
      attributes: [
        .font: labelFont,
        .foregroundColor: OmarchyTheme.text,
      ]
    )
  }

  required init?(coder: NSCoder) { fatalError("Use the programmatic initializer") }
}

final class RecoveryTextButton: RecoveryButton {
  override var intrinsicContentSize: NSSize {
    let size = super.intrinsicContentSize
    return NSSize(
      width: size.width + 24, height: atLeast(size.height, OmarchyTheme.textButtonHeight))
  }

  init(title: String, target: AnyObject?, action: Selector?) {
    super.init(compact: true)
    self.title = title
    self.target = target
    self.action = action
    font = OmarchyTheme.control
    contentTintColor = OmarchyTheme.secondaryText
    isBordered = false
    translatesAutoresizingMaskIntoConstraints = false
    heightAnchor.constraint(equalToConstant: OmarchyTheme.textButtonHeight).isActive = true
    updateVisualState()
  }

  required init?(coder: NSCoder) { fatalError("Use the programmatic initializer") }
}
