import AppKit

@main struct Check {
  static func main() {
    let app = NSApplication.shared
    app.setActivationPolicy(.prohibited)

    // Primary main button: 184x44 pt, press highlight via RecoveryButtonCell, disabled opacity, title updates.
    let primary = RecoveryPrimaryButton(title: "Install", target: nil, action: nil)
    let primarySize = primary.intrinsicContentSize
    precondition(primarySize.width >= 184 && primarySize.height == 44, "\(primarySize)")
    primary.frame = NSRect(origin: .zero, size: primarySize)

    precondition(primary.alphaValue == 1.0)
    primary.cell?.highlight(true, withFrame: primary.bounds, in: primary)
    precondition(abs(primary.alphaValue - 0.82) < 0.001, "highlight(true)=\(primary.alphaValue)")
    primary.cell?.highlight(false, withFrame: primary.bounds, in: primary)
    precondition(primary.alphaValue == 1.0, "highlight(false)=\(primary.alphaValue)")

    primary.isEnabled = false
    precondition(abs(primary.alphaValue - 0.45) < 0.001, "disabled=\(primary.alphaValue)")
    primary.cell?.highlight(true, withFrame: primary.bounds, in: primary)
    precondition(abs(primary.alphaValue - 0.45) < 0.001, "disabled+highlight=\(primary.alphaValue)")
    primary.isEnabled = true
    primary.cell?.highlight(false, withFrame: primary.bounds, in: primary)
    precondition(primary.alphaValue == 1.0, "re-enabled=\(primary.alphaValue)")

    primary.title = "Restart"
    precondition(primary.attributedTitle.string == "Restart")
    let titleFont = primary.attributedTitle.attribute(.font, at: 0, effectiveRange: nil) as? NSFont
    precondition(titleFont == OmarchyTheme.button)

    // Secondary main button and compact sheet buttons.
    let secondary = RecoverySecondaryButton(title: "Cancel", target: nil, action: nil)
    precondition(
      secondary.intrinsicContentSize.width >= 184 && secondary.intrinsicContentSize.height == 44)
    secondary.title = "Enable Debug"
    precondition(secondary.attributedTitle.string == "Enable Debug")

    let compactPrimary = RecoveryPrimaryButton(
      title: "Done", target: nil, action: nil, compact: true)
    precondition(
      compactPrimary.intrinsicContentSize.width >= 104
        && compactPrimary.intrinsicContentSize.height == 34)
    let compactSecondary = RecoverySecondaryButton(
      title: "Cancel", target: nil, action: nil, compact: true)
    precondition(
      compactSecondary.intrinsicContentSize.width >= 104
        && compactSecondary.intrinsicContentSize.height == 34)

    print(
      "PASS recovery buttons: main/compact sizing, cell highlight, disabled opacity, styled title")
  }
}
