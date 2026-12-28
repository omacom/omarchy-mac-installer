import OmarchyInstallerUXCore
import SwiftUI

/// The app's own confirmation: roomier than the system dialog, with the
/// wording, the buttons, and the space between them under the app's control.
/// Every confirmation in the installer uses this so they all look alike.
struct ConfirmationSheet: View {
  let title: String
  let message: String
  let action: String
  /// Return cancels, for a choice the person should make deliberately.
  var cancelIsDefault = false
  let onConfirm: () -> Void
  let onCancel: () -> Void

  var body: some View {
    VStack(alignment: .leading, spacing: Space.m) {
      Text(title)
        .font(OmarchyTheme.sheetTitle)
        .foregroundStyle(OmarchyTheme.text)
        .fixedSize(horizontal: false, vertical: true)
      Text(message)
        .font(OmarchyTheme.detail)
        .foregroundStyle(OmarchyTheme.secondaryText)
        .fixedSize(horizontal: false, vertical: true)
      HStack(spacing: Space.s) {
        Spacer(minLength: 0)
        Button(PlainLanguage.cancel, action: onCancel)
          .buttonStyle(
            OmarchyBorderedButtonStyle(role: cancelIsDefault ? .primary : .secondary, size: .large)
          )
          .keyboardShortcut(cancelIsDefault ? .defaultAction : .cancelAction)
          .focusEffectDisabled()
        Button(action, action: onConfirm)
          .buttonStyle(
            OmarchyBorderedButtonStyle(role: cancelIsDefault ? .secondary : .primary, size: .large)
          )
          .keyboardShortcut(cancelIsDefault ? nil : .defaultAction)
      }
      .padding(.top, Space.s)
    }
    .onExitCommand(perform: onCancel)
    .padding(Space.l + Space.xs)
    .frame(width: 400)
    .omarchyTypography()
    .foregroundStyle(OmarchyTheme.text)
    .background(OmarchyTheme.window)
  }
}
