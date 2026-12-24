import AppKit
import OmarchyInstallerUXCore
import SwiftUI

// MARK: - Building blocks

struct NativeSpinner: NSViewRepresentable {
  @Environment(\.colorScheme) private var colorScheme
  @Environment(\.controlSize) private var controlSize

  func makeNSView(context: Context) -> NSProgressIndicator {
    let view = NSProgressIndicator()
    view.style = .spinning
    view.isIndeterminate = true
    view.usesThreadedAnimation = true
    return view
  }

  func updateNSView(_ view: NSProgressIndicator, context: Context) {
    view.controlSize = isSmall ? .small : .regular
    view.appearance = NSAppearance(named: colorScheme == .dark ? .darkAqua : .aqua)
    view.startAnimation(nil)
  }

  func sizeThatFits(
    _ proposal: ProposedViewSize, nsView: NSProgressIndicator, context: Context
  ) -> CGSize? {
    let side = isSmall ? 16.0 : 32.0
    return CGSize(width: side, height: side)
  }

  static func dismantleNSView(_ view: NSProgressIndicator, coordinator: ()) {
    view.stopAnimation(nil)
  }

  private var isSmall: Bool { controlSize == .small || controlSize == .mini }
}

struct Panel<Content: View>: View {
  @ViewBuilder var content: Content

  var body: some View {
    VStack(alignment: .leading, spacing: Space.s) {
      content
    }
    .padding(.horizontal, Space.l)
    .padding(.vertical, Space.m)
    .frame(maxWidth: .infinity, alignment: .leading)
    .background(
      RoundedRectangle(cornerRadius: OmarchyTheme.cardRadius, style: .continuous)
        .fill(OmarchyTheme.card)
    )
    .overlay(
      RoundedRectangle(cornerRadius: OmarchyTheme.cardRadius, style: .continuous)
        .strokeBorder(OmarchyTheme.separator, lineWidth: 1)
    )
  }
}

struct FactGrid: View {
  let rows: [PlanFactRow]
  var labelWidth: CGFloat = 118

  var body: some View {
    VStack(alignment: .leading, spacing: Space.s) {
      ForEach(rows) { row in
        HStack(alignment: .firstTextBaseline, spacing: Space.m) {
          Text(row.label)
            .font(OmarchyTheme.body)
            .foregroundStyle(OmarchyTheme.secondaryText)
            .frame(width: labelWidth, alignment: .leading)
          Text(row.value)
            .font(row.isMonospaced ? OmarchyTheme.technical : OmarchyTheme.body)
            .foregroundStyle(OmarchyTheme.text)
            .textSelection(.enabled)
            .fixedSize(horizontal: false, vertical: true)
          Spacer(minLength: 0)
        }
      }
    }
  }
}

struct StatusBadge: View {
  enum Kind { case ok, blocked }

  let text: String
  let kind: Kind

  var body: some View {
    Text(text)
      .font(OmarchyTheme.badge)
      .foregroundStyle(
        kind == .ok ? OmarchyTheme.secondaryButtonText : OmarchyTheme.dangerBadgeText
      )
      .padding(.horizontal, Space.s + Space.xxs)
      .padding(.vertical, Space.xxs + 1)
      .background(
        Capsule().fill(
          kind == .ok ? OmarchyTheme.accent.opacity(0.14) : OmarchyTheme.danger.opacity(0.14)
        )
      )
  }
}

struct DiskBar: View {
  let macOSBytes: UInt64
  let omarchyBytes: UInt64
  var unallocatedBytes: UInt64 = 0
  var macOSSpaceCaution: String?
  /// When set, the divider between the segments is draggable and reports the
  /// Omarchy share of the disk (0...1) as it moves.
  var onAdjustOmarchyFraction: ((Double) -> Void)?
  /// Called once when the drag ends, with the final Omarchy share.
  var onCommitOmarchyFraction: ((Double) -> Void)?
  /// While set, the divider is drawn but drags are ignored (a re-plan is in
  /// flight). Keeping the handle on screen avoids it flashing off and on.
  var isFrozen = false

  var body: some View {
    GeometryReader { geometry in
      let total = max(1, Double(macOSBytes) + Double(omarchyBytes) + Double(unallocatedBytes))
      let width = geometry.size.width
      let omarchyWidth = width * Double(omarchyBytes) / total
      ZStack(alignment: .leading) {
        barSegments(width: width, total: total, omarchyWidth: omarchyWidth)
        if onAdjustOmarchyFraction != nil {
          dragHandle(width: width, omarchyWidth: omarchyWidth)
        }
      }
      .contentShape(Rectangle())
      .gesture(
        dragGesture(width: width),
        including: onAdjustOmarchyFraction == nil ? .none : .all
      )
    }
    .frame(height: 38)
    .accessibilityElement(children: .combine)
    .accessibilityLabel("Disk space")
    .accessibilityValue(
      "macOS \(PlainLanguage.bytes(macOSBytes)), Omarchy \(PlainLanguage.bytes(omarchyBytes)), free \(PlainLanguage.bytes(unallocatedBytes))"
        + (macOSSpaceCaution.map { ". " + $0 } ?? "")
    )
    .accessibilityAdjustableAction { direction in
      guard !isFrozen else { return }
      let total = max(1, Double(macOSBytes) + Double(omarchyBytes) + Double(unallocatedBytes))
      let change: Double
      switch direction {
      case .increment: change = 1_000_000_000
      case .decrement: change = -1_000_000_000
      @unknown default: return
      }
      onCommitOmarchyFraction?(min(1, max(0, (Double(omarchyBytes) + change) / total)))
    }
  }

  private func barSegments(width: CGFloat, total: Double, omarchyWidth: CGFloat) -> some View {
    let macOSBackground =
      macOSSpaceCaution == nil ? OmarchyTheme.track : OmarchyTheme.caution.opacity(0.24)
    let macOSForeground =
      macOSSpaceCaution == nil ? OmarchyTheme.secondaryText : OmarchyTheme.text
    return HStack(spacing: 0) {
      segment(
        name: "macOS",
        width: width * Double(macOSBytes) / total,
        background: macOSBackground,
        foreground: macOSForeground
      )
      if unallocatedBytes > 0 {
        segment(
          name: "Free",
          width: width * Double(unallocatedBytes) / total,
          background: OmarchyTheme.track.opacity(0.45),
          foreground: OmarchyTheme.secondaryText
        )
      }
      segment(
        name: "Omarchy",
        width: omarchyWidth,
        background: OmarchyTheme.accent,
        foreground: OmarchyTheme.accentText
      )
    }
    .clipShape(RoundedRectangle(cornerRadius: OmarchyTheme.controlRadius, style: .continuous))
  }

  private func dragHandle(width: CGFloat, omarchyWidth: CGFloat) -> some View {
    let handleWidth: CGFloat = 22
    let xOffset = min(
      max(4, width - omarchyWidth - handleWidth / 2),
      max(4, width - handleWidth - 4)
    )
    return Image(systemName: "arrow.left.and.right")
      .font(.caption2.weight(.semibold))
      .foregroundStyle(Color.primary.opacity(0.75))
      .accessibilityHidden(true)
      .frame(width: handleWidth, height: 26)
      .background(
        .regularMaterial,
        in: RoundedRectangle(cornerRadius: 6, style: .continuous)
      )
      .overlay(
        RoundedRectangle(cornerRadius: 6, style: .continuous)
          .strokeBorder(.white.opacity(0.35), lineWidth: 1)
      )
      .shadow(color: .black.opacity(0.18), radius: 3, y: 1.5)
      .offset(x: xOffset)
  }

  private func dragGesture(width: CGFloat) -> some Gesture {
    DragGesture(minimumDistance: 0)
      .onChanged { value in
        guard !isFrozen else { return }
        let x = min(max(0, value.location.x), width)
        onAdjustOmarchyFraction?(1 - Double(x / max(1, width)))
      }
      .onEnded { value in
        guard !isFrozen else { return }
        let x = min(max(0, value.location.x), width)
        onCommitOmarchyFraction?(1 - Double(x / max(1, width)))
      }
  }

  private func segment(
    name: String,
    width: CGFloat,
    background: Color,
    foreground: Color
  ) -> some View {
    ZStack {
      background
      if width >= 68 {
        Text(name)
          .font(OmarchyTheme.caption.weight(.medium))
          .foregroundStyle(foreground)
          .lineLimit(1)
          .padding(.horizontal, Space.s)
      }
    }
    .frame(width: max(0, width))
  }
}

struct ProgressTrack: View {
  @Environment(\.accessibilityReduceMotion) private var reduceMotion
  let fraction: Double?
  var controlSize: ControlSize = .regular
  var reduceMotionOverride: Bool? = nil

  private var effectiveReduceMotion: Bool {
    reduceMotionOverride ?? reduceMotion
  }

  static let indeterminateHalfCycleDuration: TimeInterval = 1.15

  private var barHeight: CGFloat {
    switch controlSize {
    case .mini, .small: 9
    default: 14
    }
  }

  /// Pure cosine ease-in-out bounce in `[0, 1]` driven directly by time rather
  /// than a stateful `.repeatForever` SwiftUI transaction, avoiding stale
  /// animation state when nearby disclosures expand, the track resizes, or the
  /// bar toggles between determinate and indeterminate modes.
  static func indeterminateNormalizedOffset(
    at date: Date,
    halfCycleDuration: TimeInterval = indeterminateHalfCycleDuration
  ) -> Double {
    let timestamp = date.timeIntervalSinceReferenceDate
    guard halfCycleDuration.isFinite, halfCycleDuration > 0, timestamp.isFinite else {
      return 0.5
    }
    let fullCycle = halfCycleDuration * 2
    let remainder = timestamp.truncatingRemainder(dividingBy: fullCycle)
    let elapsed = remainder < 0 ? remainder + fullCycle : remainder
    let linearPhase =
      elapsed <= halfCycleDuration
      ? elapsed / halfCycleDuration
      : (fullCycle - elapsed) / halfCycleDuration
    return 0.5 * (1 - cos(.pi * linearPhase))
  }

  static func indeterminatePillRect(
    in size: CGSize,
    barHeight: CGFloat,
    normalizedOffset: Double
  ) -> CGRect {
    let width = max(0, size.width)
    let height = max(0, size.height)
    guard width > 0, height > 0 else { return .zero }
    let pillWidth = min(width, max(barHeight * 3, width * 0.34))
    let travel = max(0, width - pillWidth)
    let clampedOffset = normalizedOffset.isFinite ? min(1, max(0, normalizedOffset)) : 0.5
    return CGRect(
      x: travel * clampedOffset,
      y: 0,
      width: pillWidth,
      height: height
    )
  }

  var body: some View {
    ZStack(alignment: .leading) {
      Capsule()
        .fill(OmarchyTheme.track)
      if let fraction {
        GeometryReader { geometry in
          let width = max(0, geometry.size.width)
          let clamped = min(1, max(0, fraction))
          Capsule()
            .fill(OmarchyTheme.accent)
            .frame(width: clamped > 0 ? min(width, max(barHeight, width * clamped)) : 0)
            .animation(effectiveReduceMotion ? nil : .easeOut(duration: 0.22), value: clamped)
        }
      } else if effectiveReduceMotion {
        GeometryReader { geometry in
          let rect = Self.indeterminatePillRect(
            in: geometry.size,
            barHeight: barHeight,
            normalizedOffset: 0.5
          )
          Capsule()
            .fill(OmarchyTheme.accent)
            .frame(width: rect.width)
            .offset(x: rect.minX)
        }
      } else {
        TimelineView(.animation) { context in
          let position = Self.indeterminateNormalizedOffset(at: context.date)
          let height = barHeight
          Canvas { graphics, size in
            let rect = Self.indeterminatePillRect(
              in: size,
              barHeight: height,
              normalizedOffset: position
            )
            guard rect.width > 0, rect.height > 0 else { return }
            graphics.fill(
              Path(roundedRect: rect, cornerRadius: rect.height / 2),
              with: .color(OmarchyTheme.accent)
            )
          }
        }
      }
    }
    .frame(maxWidth: .infinity)
    .frame(height: barHeight)
    .accessibilityRepresentation {
      if let fraction {
        ProgressView("Progress", value: min(1, max(0, fraction)))
      } else {
        ProgressView("In progress")
      }
    }
  }
}

struct RecoveryStepRow: View {
  let step: RecoveryStep

  var body: some View {
    HStack(alignment: .center, spacing: Space.s + Space.xxs) {
      Text("\(step.number)")
        .font(OmarchyTheme.numeral)
        .foregroundStyle(OmarchyTheme.accentText)
        .frame(width: 22, height: 22)
        .background(Circle().fill(OmarchyTheme.accent))
        .accessibilityHidden(true)
      VStack(alignment: .leading, spacing: Space.xxs) {
        Text(step.title)
          .font(OmarchyTheme.heading)
        if let detail = step.detail {
          Text(detail)
            .omarchyHelpText()
        }
      }
      Spacer(minLength: 0)
    }
    .padding(.horizontal, Space.m)
    .padding(.vertical, Space.s)
    .background(
      RoundedRectangle(cornerRadius: OmarchyTheme.cardRadius, style: .continuous)
        .fill(OmarchyTheme.card)
    )
    .overlay(
      RoundedRectangle(cornerRadius: OmarchyTheme.cardRadius, style: .continuous)
        .strokeBorder(OmarchyTheme.separator, lineWidth: 1)
    )
    .accessibilityElement(children: .combine)
    .accessibilityLabel(
      Text(
        step.detail.map { "Step \(step.number). \(step.title). \($0)" }
          ?? "Step \(step.number). \(step.title)"
      )
    )
  }
}

/// A warning the user must read: an icon, primary-colour text, and a tinted
/// background so contrast stays clear in both light and dark appearances.
struct CautionCallout: View {
  let text: String
  var systemImage = "exclamationmark.triangle.fill"

  var body: some View {
    HStack(alignment: .firstTextBaseline, spacing: Space.s) {
      Image(systemName: systemImage)
        .foregroundStyle(OmarchyTheme.caution)
        .accessibilityHidden(true)
      Text(text)
        .font(OmarchyTheme.caption)
        .foregroundStyle(OmarchyTheme.text)
        .fixedSize(horizontal: false, vertical: true)
      Spacer(minLength: 0)
    }
    .padding(.horizontal, Space.m)
    .padding(.vertical, Space.xs + Space.xxs)
    .background(
      RoundedRectangle(cornerRadius: OmarchyTheme.controlRadius, style: .continuous)
        .fill(OmarchyTheme.caution.opacity(0.12))
    )
    .accessibilityElement(children: .combine)
    .accessibilityLabel(Text("Warning: \(text)"))
  }
}

/// Standard labelled form input shared by authorization and removal sheets.
struct FormField<Content: View>: View {
  let label: String
  var reason: String? = nil
  var labelSpacing: CGFloat = Space.xs + Space.xxs
  var fieldLeadingInset: CGFloat = 0
  @ViewBuilder let content: () -> Content

  var body: some View {
    VStack(alignment: .leading, spacing: labelSpacing) {
      Text(label)
        .font(OmarchyTheme.caption.weight(.medium))
        .foregroundStyle(OmarchyTheme.secondaryText)
      content()
        .controlSize(.large)
        .padding(.leading, fieldLeadingInset)
        .padding(.trailing, 1)
      if let reason {
        Text(reason)
          .font(OmarchyTheme.caption)
          .foregroundStyle(OmarchyTheme.secondaryText)
          .fixedSize(horizontal: false, vertical: true)
      }
    }
    .frame(maxWidth: .infinity, alignment: .leading)
  }
}

/// Raw error text, kept verbatim so nothing is lost behind plain language.
struct TechnicalDetailText: View {
  let text: String

  var body: some View {
    Text(text)
      .font(OmarchyTheme.technical)
      .foregroundStyle(OmarchyTheme.secondaryText)
      .textSelection(.enabled)
      .fixedSize(horizontal: false, vertical: true)
      .padding(Space.s + Space.xxs)
      .frame(maxWidth: .infinity, alignment: .leading)
      .background(
        RoundedRectangle(cornerRadius: OmarchyTheme.controlRadius, style: .continuous)
          .fill(OmarchyTheme.window)
      )
  }
}

/// Classic native macOS bordered push buttons (`6pt` corners, `28pt` height)
/// paired with Tokyo Night Accent (`#7AA2F7` + `#151722` dark text in dark mode,
/// `#2E7DE9` + white in light mode) so contrast stays AAA in dark mode without
/// Tahoe glass pill glow or tint leakage.
struct OmarchyBorderedButtonStyle: ButtonStyle {
  enum Role {
    case primary
    case secondary
    case danger
  }

  let role: Role
  let size: ControlSize

  func makeBody(configuration: Configuration) -> some View {
    OmarchyBorderedButtonBody(configuration: configuration, role: role, size: size)
  }
}

private struct OmarchyBorderedButtonBody: View {
  let configuration: ButtonStyleConfiguration
  let role: OmarchyBorderedButtonStyle.Role
  let size: ControlSize

  @Environment(\.colorScheme) private var colorScheme
  @Environment(\.isEnabled) private var isEnabled
  @Environment(\.accessibilityReduceMotion) private var reduceMotion
  @State private var isHovered = false

  private var isSmall: Bool { size == .small || size == .mini }
  private var cornerRadius: CGFloat { isSmall ? 5 : OmarchyTheme.buttonRadius }
  private var height: CGFloat { isSmall ? 22 : OmarchyTheme.buttonHeight }
  private var horizontalPadding: CGFloat { isSmall ? 8 : 14 }

  var body: some View {
    let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
    let isDark = colorScheme == .dark
    let pressed = isEnabled && configuration.isPressed
    let hovered = isEnabled && isHovered

    configuration.label
      .font(isSmall ? OmarchyTheme.caption.weight(.medium) : OmarchyTheme.body.weight(.medium))
      .lineLimit(1)
      .foregroundStyle(foregroundColor(pressed: pressed, hovered: hovered))
      .padding(.horizontal, horizontalPadding)
      .frame(height: height)
      .background(
        shape.fill(backgroundColor(isDark: isDark, pressed: pressed, hovered: hovered))
      )
      .overlay(
        shape
          .strokeBorder(
            borderColor(isDark: isDark, pressed: pressed, hovered: hovered), lineWidth: 0.5)
      )
      .overlay(alignment: .top) {
        if isDark || role == .primary || role == .danger {
          shape
            .strokeBorder(
              LinearGradient(
                colors: [
                  Color.white.opacity(topHighlightOpacity(isDark: isDark)),
                  Color.clear,
                ],
                startPoint: .top,
                endPoint: .center
              ),
              lineWidth: 0.75
            )
            .allowsHitTesting(false)
        }
      }
      .shadow(
        color: Color.black.opacity(isDark ? 0.26 : 0.09),
        radius: isDark ? 1.5 : 1,
        y: 1
      )
      .opacity(isEnabled ? 1 : 0.42)
      .saturation(isEnabled ? 1 : 0.45)
      .scaleEffect(pressed && !reduceMotion ? 0.985 : 1)
      .animation(reduceMotion ? nil : .easeOut(duration: 0.11), value: pressed)
      .animation(reduceMotion ? nil : .easeOut(duration: 0.13), value: hovered)
      .contentShape(shape)
      .onHover { isHovered = $0 }
  }

  private func foregroundColor(pressed: Bool, hovered: Bool) -> Color {
    switch role {
    case .primary, .danger:
      OmarchyTheme.accentText
    case .secondary:
      OmarchyTheme.secondaryButtonText
    }
  }

  private func backgroundColor(isDark: Bool, pressed: Bool, hovered: Bool) -> Color {
    switch role {
    case .primary:
      if pressed {
        return OmarchyTheme.accent.opacity(isDark ? 0.84 : 0.88)
      }
      if hovered {
        return isDark
          ? Color(red: 0.54, green: 0.69, blue: 1.0) : Color(red: 0.14, green: 0.44, blue: 0.86)
      }
      return OmarchyTheme.accent
    case .secondary:
      if pressed {
        return isDark
          ? Color(red: 0.16, green: 0.18, blue: 0.27) : Color(red: 0.91, green: 0.92, blue: 0.95)
      }
      if hovered {
        return isDark
          ? Color(red: 0.23, green: 0.26, blue: 0.37) : Color(red: 0.97, green: 0.98, blue: 1.0)
      }
      return OmarchyTheme.secondaryButtonFill
    case .danger:
      if pressed {
        return OmarchyTheme.danger.opacity(isDark ? 0.84 : 0.88)
      }
      if hovered {
        return isDark
          ? Color(red: 1.0, green: 0.53, blue: 0.62) : Color(red: 0.76, green: 0.09, blue: 0.30)
      }
      return OmarchyTheme.danger
    }
  }

  private func borderColor(isDark: Bool, pressed: Bool, hovered: Bool) -> Color {
    switch role {
    case .primary, .danger:
      return isDark ? Color.white.opacity(0.18) : Color.black.opacity(0.12)
    case .secondary:
      if hovered {
        return isDark ? Color.white.opacity(0.22) : Color.black.opacity(0.24)
      }
      return isDark ? Color.white.opacity(0.13) : Color.black.opacity(0.18)
    }
  }

  private func topHighlightOpacity(isDark: Bool) -> Double {
    switch role {
    case .primary, .danger: isDark ? 0.32 : 0.24
    case .secondary: 0.14
    }
  }
}

extension View {
  func omarchyPrimaryButton(size: ControlSize = .large) -> some View {
    buttonStyle(OmarchyBorderedButtonStyle(role: .primary, size: size))
  }

  func omarchySecondaryButton(size: ControlSize = .large) -> some View {
    buttonStyle(OmarchyBorderedButtonStyle(role: .secondary, size: size))
  }

  func omarchyDangerButton(size: ControlSize = .large) -> some View {
    buttonStyle(OmarchyBorderedButtonStyle(role: .danger, size: size))
  }
}
