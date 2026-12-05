import AppKit
import OmarchyAppleInstallerTrustCore
import OmarchyInstallerUXCore
import SwiftUI

struct OmarchyBootloaderUpdateSheet: View {
  let isSimulation: Bool
  let onBusyChanged: (Bool) -> Void
  let onClose: () -> Void

  @State private var reply: BootloaderUpdateReply?
  @State private var username = NSUserName()
  @State private var password = ""
  @State private var busy = false
  @State private var message = "Checking your Omarchy installation’s bootloader…"
  @State private var errorNotice: String?
  @State private var client: AuthenticatedEngineXPCSubmitter?
  @State private var needsAccountFirst = false
  @State private var reenablingHelper = false
  @State private var activeAction: BootloaderUpdateAction?
  @State private var contentHeight: CGFloat = 0
  @State private var footerHeight: CGFloat = 0
  @State private var measuredHeightCap: CGFloat?

  init(
    isSimulation: Bool,
    onBusyChanged: @escaping (Bool) -> Void,
    onClose: @escaping () -> Void
  ) {
    self.isSimulation = isSimulation
    self.onBusyChanged = onBusyChanged
    self.onClose = onClose
    _measuredHeightCap = State(
      initialValue: NSApp?.mainWindow.flatMap(RemovalSheetLayout.heightCap(for:)))
  }

  private var heightCap: CGFloat {
    measuredHeightCap ?? RemovalSheetLayout.fallbackHeightCap()
  }

  private var bodyHeight: CGFloat {
    RemovalSheetLayout.bodyHeight(
      content: contentHeight, footer: footerHeight, cap: heightCap)
  }

  private var bodyScrolls: Bool { contentHeight > bodyHeight + 0.5 }

  private var heading: String {
    guard let state = reply?.state else { return "Update Bootloader" }
    switch state {
    case .readyToUpgrade: return "Update Bootloader"
    case .needsLinuxUpdate: return "Update Omarchy First"
    case .stagedPendingRecovery: return "Bootloader Update Staged"
    case .inProgressInRecovery: return "Finish Update in Recovery"
    case .upToDate: return "Bootloader Up to Date"
    case .notApplicable: return "Update Bootloader"
    }
  }

  private var progressText: String {
    if needsAccountFirst { return "Setting up the installer service…" }
    switch activeAction {
    case .stageUpgrade: return "Staging the Mach-O bootloader update…"
    case .stageRollback: return "Staging rollback to the raw bootloader…"
    case .cancelPending: return "Cancelling the pending bootloader update…"
    case .rearmRecovery: return "Preparing Recovery resume…"
    case .inspect, nil: return "Checking your Omarchy installation…"
    }
  }

  private var continueTitle: String {
    reenablingHelper ? PlainLanguage.removalTurnOnAndContinue : PlainLanguage.removalContinue
  }

  var body: some View {
    VStack(spacing: 0) {
      ScrollView(.vertical) {
        scrollingContent
          .onGeometryChange(for: CGFloat.self) {
            $0.size.height
          } action: {
            contentHeight = $0
          }
      }
      .contentMargins(.bottom, bodyScrolls ? 18 : 0, for: .scrollContent)
      .frame(height: bodyHeight)
      .scrollBounceBehavior(.basedOnSize)
      footer
        .onGeometryChange(for: CGFloat.self) {
          $0.size.height
        } action: {
          footerHeight = $0
        }
        .overlay(alignment: .top) { if bodyScrolls { Divider() } }
    }
    .frame(width: 520)
    .omarchyTypography()
    .foregroundStyle(OmarchyTheme.text)
    .background(OmarchyTheme.window)
    .interactiveDismissDisabled(busy)
    .task { await prepare() }
    .onDisappear { password = "" }
    .onChange(of: busy) { _, value in onBusyChanged(value) }
  }

  private var scrollingContent: some View {
    VStack(alignment: .leading, spacing: 16) {
      Text(heading)
        .font(OmarchyTheme.title)
        .foregroundStyle(OmarchyTheme.accent)

      if !busy, let errorNotice {
        HStack(alignment: .top, spacing: 8) {
          Image(systemName: "exclamationmark.triangle.fill")
          Text(errorNotice)
        }
        .font(OmarchyTheme.body)
        .foregroundStyle(OmarchyTheme.caution)
        .fixedSize(horizontal: false, vertical: true)
        .accessibilityIdentifier("bootloader-update-error")
      }

      if busy {
        EmptyView()
      } else if reenablingHelper && needsAccountFirst {
        HStack(alignment: .top, spacing: 8) {
          Image(systemName: "switch.2")
          Text(message)
        }
        .font(OmarchyTheme.body)
        .foregroundStyle(OmarchyTheme.caution)
        .fixedSize(horizontal: false, vertical: true)
      } else {
        Text(message)
          .font(OmarchyTheme.body)
          .fixedSize(horizontal: false, vertical: true)
          .accessibilityIdentifier("bootloader-update-message")
      }

      if !busy, let reply {
        switch reply.state {
        case .readyToUpgrade:
          Text(
            "Your Linux system, files, and macOS partition stay untouched. After staging, restart into Startup Options to authorize the update in Recovery."
          )
          .font(OmarchyTheme.body)
          .foregroundStyle(OmarchyTheme.secondaryText)
          .fixedSize(horizontal: false, vertical: true)
        case .needsLinuxUpdate:
          Text(
            "Boot into Omarchy, run a system update (omarchy-update or sudo pacman -Syu), restart into macOS, and open Update Bootloader again."
          )
          .font(OmarchyTheme.body)
          .foregroundStyle(OmarchyTheme.secondaryText)
          .fixedSize(horizontal: false, vertical: true)
        case .stagedPendingRecovery, .inProgressInRecovery:
          if !reply.needsRecoveryRearm {
            let name = reply.volumeName ?? "Omarchy"
            VStack(alignment: .leading, spacing: 8) {
              Text("Next steps:")
                .font(OmarchyTheme.body.weight(.semibold))
              Text("1. Shut down this Mac from the Apple menu.")
              Text(
                "2. Hold the power button continuously until “Loading startup options” appears.")
              Text("3. Select “\(name)” and click Continue to complete the update in Recovery.")
            }
            .font(OmarchyTheme.body)
            .foregroundStyle(OmarchyTheme.secondaryText)
            .fixedSize(horizontal: false, vertical: true)
          }
        case .upToDate, .notApplicable:
          EmptyView()
        }
      }
    }
    .frame(maxWidth: .infinity, alignment: .leading)
    .padding([.horizontal, .top], 26)
  }

  private var footer: some View {
    VStack(alignment: .leading, spacing: 18) {
      if needsAccountFirst && reply == nil && !isSimulation {
        accountFields
      }
      if busy {
        HStack(spacing: 10) {
          ProgressView().controlSize(.small)
          Text(progressText)
            .font(OmarchyTheme.detail)
        }
        .foregroundStyle(OmarchyTheme.secondaryText)
      }
      HStack(spacing: 12) {
        Spacer()
        Button("Close") {
          password = ""
          onClose()
        }
        .omarchySecondaryButton()
        .keyboardShortcut(.cancelAction)
        .focusEffectDisabled()
        .disabled(busy)

        if needsAccountFirst && reply == nil && !isSimulation {
          if reenablingHelper {
            Button(PlainLanguage.openLoginItems) {
              NSWorkspace.shared.open(PlainLanguage.loginItemsSettingsURL)
            }
            .omarchySecondaryButton()
            .focusEffectDisabled()
          }
          Button(continueTitle) { Task { await setUpHelperThenScan() } }
            .omarchyPrimaryButton()
            .keyboardShortcut(.defaultAction)
            .disabled(busy || username.isEmpty || password.isEmpty)
        }

        if let reply, !busy {
          switch reply.state {
          case .readyToUpgrade:
            if let ticket = reply.ticket {
              Button("Stage Bootloader Update") {
                Task { await runAction(.stageUpgrade, ticket: ticket) }
              }
              .omarchyPrimaryButton()
              .keyboardShortcut(.defaultAction)
              .accessibilityIdentifier("stage-bootloader-update")
            }
          case .needsLinuxUpdate:
            Button("Check Again") {
              Task { await prepare() }
            }
            .omarchyPrimaryButton()
          case .stagedPendingRecovery:
            if let ticket = reply.ticket {
              Button("Cancel Pending Update") {
                Task { await runAction(.cancelPending, ticket: ticket) }
              }
              .omarchySecondaryButton()
              .accessibilityIdentifier("cancel-bootloader-update")
              if reply.needsRecoveryRearm {
                Button("Prepare Recovery Resume") {
                  Task { await runAction(.rearmRecovery, ticket: ticket) }
                }
                .omarchyPrimaryButton()
                .keyboardShortcut(.defaultAction)
                .accessibilityIdentifier("rearm-bootloader-update")
              }
            }
          case .inProgressInRecovery:
            if reply.needsRecoveryRearm, let ticket = reply.ticket {
              Button("Prepare Recovery Resume") {
                Task { await runAction(.rearmRecovery, ticket: ticket) }
              }
              .omarchyPrimaryButton()
              .keyboardShortcut(.defaultAction)
              .accessibilityIdentifier("rearm-bootloader-update")
            }
          case .upToDate:
            if reply.canRollback, let ticket = reply.ticket {
              Button("Roll Back to Raw Bootloader") {
                Task { await runAction(.stageRollback, ticket: ticket) }
              }
              .omarchySecondaryButton()
              .accessibilityIdentifier("rollback-bootloader-update")
            }
          case .notApplicable:
            EmptyView()
          }
        }
      }
      .padding(.top, 4)
    }
    .frame(maxWidth: .infinity, alignment: .leading)
    .padding(.horizontal, 26)
    .padding(.top, 18)
    .padding(.bottom, 26)
  }

  private var accountFields: some View {
    VStack(alignment: .leading, spacing: 7) {
      Text("macOS administrator account").foregroundStyle(OmarchyTheme.secondaryText)
      TextField("Account name", text: $username)
        .textFieldStyle(.roundedBorder)
        .textContentType(.username)
        .autocorrectionDisabled()
      SecureField("macOS password", text: $password)
        .textFieldStyle(.roundedBorder)
        .textContentType(.password)
        .privacySensitive()
    }
    .font(OmarchyTheme.body)
  }

  @MainActor private func prepare(preservingError: String? = nil) async {
    guard !busy else { return }
    busy = true
    activeAction = .inspect
    errorNotice = preservingError
    defer {
      busy = false
      activeAction = nil
    }
    reply = nil
    message = "Checking your Omarchy installation’s bootloader…"
    #if DEBUG
      if isSimulation {
        try? await Task.sleep(for: .milliseconds(250))
        let simulated = BootloaderUpdateReply(
          ticket: "sim-ticket",
          state: .readyToUpgrade,
          volumeName: "Omarchy",
          currentMode: "raw",
          targetMode: "macho",
          auraVersion: "1.0.0b18-gbddf4541",
          dtbCount: 139,
          message:
            "Ready to upgrade Stage 1 to Aura 1.0.0b18 Mach-O (enables native deep sleep). Verified live Stage 2 (simulated)."
        )
        reply = simulated
        message = simulated.message
        return
      }
    #endif
    switch RemovalHelperStart(helper: await InstallerHelperSetup.probeDisplay()) {
    case .busy:
      message = PlainLanguage.removalServiceBusy
      return
    case .scan:
      break
    case .credentialsFirst:
      needsAccountFirst = true
      message = PlainLanguage.removalCredentialsFirst
      return
    case .switchedOff:
      needsAccountFirst = true
      reenablingHelper = true
      message = PlainLanguage.removalSwitchedOff
      return
    case .unavailable:
      message = PlainLanguage.removalServiceMissing
      return
    }
    do {
      let submitter = try InstallerHelperSetup.submitter()
      client = submitter
      let result = try await submitter.bootloaderUpdate(action: .inspect)
      if let err = result.actionError {
        errorNotice = err
      }
      reply = result
      message = result.message
    } catch {
      message =
        InstallerHelperSetup.canInstall
        ? PlainLanguage.removalServiceNotResponding : PlainLanguage.removalServiceMissing
    }
  }

  @MainActor private func setUpHelperThenScan() async {
    guard needsAccountFirst, !busy else { return }
    let authorization: MachineOwnerAuthorization
    do {
      authorization = try MachineOwnerAuthorization(
        username: username, password: Data(password.utf8))
    } catch {
      message = "Enter a valid macOS administrator account and password."
      return
    }
    password = ""
    busy = true
    message = "Setting up the installer service…"
    do {
      try await InstallerHelperSetup.ensure(
        authorization, reenablingSwitchedOff: reenablingHelper)
    } catch {
      busy = false
      message = PlainLanguage.removalHelperSetupMessage(for: error)
      return
    }
    busy = false
    needsAccountFirst = false
    reenablingHelper = false
    await prepare()
  }

  @MainActor private func runAction(_ action: BootloaderUpdateAction, ticket: String) async {
    guard !busy else { return }
    busy = true
    activeAction = action
    errorNotice = nil
    defer {
      busy = false
      activeAction = nil
    }
    #if DEBUG
      if isSimulation {
        try? await Task.sleep(for: .milliseconds(350))
        switch action {
        case .stageUpgrade:
          let staged = BootloaderUpdateReply(
            ticket: "sim-ticket-staged",
            state: .stagedPendingRecovery,
            volumeName: "Omarchy",
            currentMode: "raw",
            targetMode: "macho",
            message:
              "Bootloader update staged for “Omarchy” (simulated). Shut down and hold the power button to finish in Recovery."
          )
          reply = staged
          message = staged.message
        case .stageRollback:
          let staged = BootloaderUpdateReply(
            ticket: "sim-ticket-rollback",
            state: .stagedPendingRecovery,
            volumeName: "Omarchy",
            currentMode: "macho",
            targetMode: "raw",
            message: "Rollback to raw Stage 1 staged for “Omarchy” (simulated)."
          )
          reply = staged
          message = staged.message
        case .rearmRecovery:
          let rearmed = BootloaderUpdateReply(
            state: .inProgressInRecovery,
            volumeName: "Omarchy",
            needsRecoveryRearm: false,
            message: "Recovery auto-launch re-armed (simulated)."
          )
          reply = rearmed
          message = rearmed.message
        case .cancelPending:
          busy = false
          activeAction = nil
          await prepare()
        case .inspect:
          break
        }
        return
      }
    #endif
    guard let client else {
      errorNotice = PlainLanguage.removalServiceNotResponding
      return
    }
    do {
      let result = try await client.bootloaderUpdate(action: action, ticket: ticket)
      if let err = result.actionError {
        busy = false
        activeAction = nil
        await prepare(preservingError: err)
        return
      }
      // Re-inspect so the UI immediately holds a fresh ticket for the new state
      // (for example, enabling Cancel Pending Update right after staging).
      busy = false
      activeAction = nil
      await prepare()
    } catch {
      errorNotice =
        "Couldn’t reach the installer service to complete the bootloader update action. Close and reopen Update Bootloader to check status."
    }
  }
}
