import AppKit
import SwiftUI

/// Design tokens for the installer: Tokyo Night light/dark brand palette with
/// native macOS proportional SF Pro typography, keeping SF Mono for the
/// Omarchy wordmark, eyebrow metadata, and technical blocks.
enum OmarchyTheme {
  // MARK: Palette

  // Dark palette: omarchy.org's Tokyo Night tokens (background night/storm,
  // foreground lavender, blue accent, red and yellow from the same scheme).
  // Secondary text is the accent, slightly muted and kept at 4.5:1 or better
  // for small sizes. Light palette: the Tokyo Night "Day" counterparts,
  // darkened where small text needs contrast.
  static let windowNSColor = dynamicNSColor(light: 0xE1_E2E7, dark: 0x1A_1B26)
  static let window = Color(nsColor: windowNSColor)
  static let card = dynamic(light: 0xFF_FFFF, dark: 0x24_283B)
  static let text = dynamic(light: 0x37_60BF, dark: 0xC0_CAF5)
  static let secondaryText = dynamic(light: 0x4A_5A9E, dark: 0x7A_A2F7, darkOpacity: 0.9)
  static let separator = dynamic(light: 0xC4_C8DA, dark: 0x41_4868)
  static let track = dynamic(light: 0xD0_D5E3, dark: 0x2F_334D)
  static let accent = dynamic(light: 0x2E_7DE9, dark: 0x7A_A2F7)
  static let accentText = dynamic(light: 0xFF_FFFF, dark: 0x15_1722)
  static let secondaryButtonFill = dynamic(light: 0xFF_FFFF, dark: 0x32_3750)
  static let secondaryButtonText = dynamic(light: 0x24_335A, dark: 0xD5_DDF8)
  static let success = dynamic(light: 0x48_5E30, dark: 0x9E_CB6B)
  static let danger = dynamic(light: 0xD6_1F58, dark: 0xF7_768E)
  static let dangerBadgeText = dynamic(light: 0x9E_1240, dark: 0xF7_768E)
  static let caution = dynamic(light: 0x8C_6C3E, dark: 0xE0_AF68)

  // MARK: Metrics

  static let cardRadius: CGFloat = 12
  static let controlRadius: CGFloat = 8
  static let buttonRadius: CGFloat = 6
  static let chipRadius: CGFloat = 4
  static let buttonHeight: CGFloat = 28
  static let helpLineSpacing: CGFloat = 2

  // MARK: Type

  // Native proportional SF Pro system text styles for headings, prose, labels,
  // and controls; SF Mono is reserved for eyebrow metadata and technical logs.
  static let title = Font.title2.weight(.semibold)
  static let sheetTitle = Font.title3.weight(.semibold)
  static let display = Font.system(.callout, design: .rounded).weight(.semibold)
  static let heading = Font.headline
  static let label = Font.body.weight(.medium)
  static let sectionLabel = Font.subheadline.weight(.semibold)
  static let eyebrow = mono(13, .semibold)
  static let body = Font.body
  static let detail = Font.callout
  static let caption = Font.subheadline
  static let control = Font.body
  static let badge = Font.body.weight(.medium)
  static let technical = Font.system(.subheadline, design: .monospaced)
  static let numeral = Font.body.weight(.medium).monospacedDigit()

  static func mono(_ size: CGFloat, _ weight: Font.Weight = .regular) -> Font {
    .system(size: size, weight: weight, design: .monospaced)
  }

  private static func dynamicNSColor(light: Int, dark: Int, darkOpacity: CGFloat = 1) -> NSColor {
    NSColor(name: nil) { appearance in
      let isDark =
        appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua
      return isDark ? NSColor(hex: dark, alpha: darkOpacity) : NSColor(hex: light)
    }
  }

  private static func dynamic(light: Int, dark: Int, darkOpacity: CGFloat = 1) -> Color {
    Color(nsColor: dynamicNSColor(light: light, dark: dark, darkOpacity: darkOpacity))
  }
}

/// The spacing scale: a 4-pt base on an 8-pt rhythm.
enum Space {
  static let xxs: CGFloat = 2
  static let xs: CGFloat = 4
  static let s: CGFloat = 8
  static let m: CGFloat = 12
  static let l: CGFloat = 16
  static let xl: CGFloat = 24
  static let xxl: CGFloat = 32
}

extension View {
  /// Small secondary help text that may wrap onto several lines.
  func omarchyHelpText() -> some View {
    font(OmarchyTheme.detail)
      .foregroundStyle(OmarchyTheme.secondaryText)
      .lineSpacing(OmarchyTheme.helpLineSpacing)
      .fixedSize(horizontal: false, vertical: true)
  }

  /// The default proportional typography for windows and sheets.
  func omarchyTypography() -> some View {
    font(OmarchyTheme.body)
  }
}

extension NSColor {
  fileprivate convenience init(hex: Int, alpha: CGFloat = 1) {
    self.init(
      srgbRed: CGFloat((hex >> 16) & 0xFF) / 255,
      green: CGFloat((hex >> 8) & 0xFF) / 255,
      blue: CGFloat(hex & 0xFF) / 255,
      alpha: alpha
    )
  }
}
