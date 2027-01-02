import AppKit
import OmarchyAppleInstallerTrustCore
import OmarchyInstallerUXCore
import SwiftUI

/// Plain-language copy and formatting for the firmware upgrade sheet.
/// Keeps every user-visible string free of internal jargon and file paths.
enum UpgradeSheetCopy {
  struct PlainErrorDisplay: Equatable, Sendable {
    let headline: String
    let whatHappened: String
    let safety: String
    let nextStep: String
  }

  struct UndoDisplay: Equatable, Sendable {
    let summary: String
    let whatGoes: [String]
    let whatStays: [String]
    let removeWarning: String
  }

  static let readySteps: [RecoveryStep] = [
    RecoveryStep(
      number: 1,
      title: "Shut down this Mac",
      detail: "Save your work first, then wait about 20 seconds after the screen turns off."),
    RecoveryStep(
      number: 2,
      title: "Hold the power button",
      detail: "Press and hold until “Loading startup options” appears."),
    RecoveryStep(
      number: 3,
      title: "Finish the upgrade",
      detail: "Choose Omarchy 27.2, click Continue, then sign in with your macOS account."),
  ]

  static let readyChangedMindNote =
    "Changed your mind? Choose Undo Upgrade to restore your previous startup disk and remove Omarchy 27.2."

  static let detailsStartupNote =
    "Omarchy 27.2 becomes the startup disk for Recovery. You can restore your previous startup disk anytime with Undo Upgrade."

  static func cleanFirmwareVersion(_ raw: String) -> String {
    var cleaned = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    if let range = cleaned.range(
      of: #"\s*\(stub\)\s*$"#, options: [.regularExpression, .caseInsensitive])
    {
      cleaned.removeSubrange(range)
    }
    return cleaned.trimmingCharacters(in: .whitespacesAndNewlines)
  }

  static func formatSize(_ bytes: UInt64) -> String {
    ByteCountFormatter.string(fromByteCount: Int64(bytes), countStyle: .decimal)
  }

  static func formatProgressPair(completed: UInt64, total: UInt64) -> String {
    if total >= 1_000_000_000 {
      let c = Double(completed) / 1_000_000_000.0
      let t = Double(total) / 1_000_000_000.0
      return String(format: "%.1f of %.1f GB", c, t)
    }
    if total >= 1_000_000 {
      let c = Double(completed) / 1_000_000.0
      let t = Double(total) / 1_000_000.0
      return String(format: "%.0f of %.0f MB", c, t)
    }
    return "\(formatSize(completed)) of \(formatSize(total))"
  }

  static func planSubtitle(for ticket: OmarchyFirmwareUpgradeTicket) -> String {
    let lower = ticket.summary.lowercased()
    if lower.contains("already enrolled") {
      return "Firmware 27.2 is already set up. Restart your Mac to start Omarchy on 27.2."
    }
    if lower.contains("already prepared") || lower.contains("prepared for recovery") {
      return "Firmware 27.2 is already prepared. Shut down your Mac to finish in Recovery."
    }
    if ticket.isResume {
      return
        "Continue preparing newer Apple firmware. Your files, apps and settings stay as they are."
    }
    return
      "Omarchy will run on newer Apple firmware. Your files, apps and settings stay as they are."
  }

  static func planBullets(for ticket: OmarchyFirmwareUpgradeTicket) -> [String] {
    let spaceLine =
      ticket.spaceRequiredBytes > 0
      ? "Uses \(formatSize(ticket.spaceRequiredBytes)) from macOS"
      : "Uses space already set aside from macOS"
    return [
      spaceLine,
      "Your current Omarchy stays as a backup",
      "You finish in Recovery with your macOS password",
    ]
  }

  static func detailsRows(for ticket: OmarchyFirmwareUpgradeTicket) -> [PlanFactRow] {
    [
      PlanFactRow(
        label: "Firmware",
        value: "\(cleanFirmwareVersion(ticket.currentOmarchyFirmware)) → \(ticket.targetFirmware)"),
      PlanFactRow(
        label: "macOS after",
        value: formatSize(ticket.macOSBytesAfter)),
      PlanFactRow(
        label: "Shared EFI",
        value: "Uses your existing EFI partition"),
    ]
  }

  static func undoDisplay(for ticket: OmarchyFirmwareUpgradeTicket) -> UndoDisplay {
    let returned =
      ticket.spaceRequiredBytes > 0
      ? " (returns \(formatSize(ticket.spaceRequiredBytes)) to macOS)"
      : ""
    var whatGoes = [String]()
    let needsRestore = ticket.plannedChanges.contains {
      $0.title.lowercased().contains("restore your previous startup disk")
    }
    if needsRestore {
      whatGoes.append("Restores your previous startup disk first")
    }
    let removesPartition = ticket.plannedChanges.contains {
      $0.title.lowercased().contains("remove only")
    }
    if removesPartition {
      whatGoes.append("Only \(ticket.upgradeStubName)\(returned)")
    } else {
      whatGoes.append("Unfinished upgrade space\(returned)")
    }
    return UndoDisplay(
      summary: "Removes only \(ticket.upgradeStubName) and returns its space to macOS.",
      whatGoes: whatGoes,
      whatStays: [
        "Your current \(ticket.oldStubName) backup",
        "All your Linux files, apps and settings",
        "Your macOS files",
      ],
      removeWarning:
        "Unlike Remove Omarchy (which deletes all of Omarchy and its files), Undo removes only \(ticket.upgradeStubName)."
    )
  }

  static func plainProgressLine(for snapshot: FirmwareUpgradeProgressSnapshot) -> String {
    if let completed = snapshot.bytesCompleted, let total = snapshot.bytesTotal, total > 0 {
      let pair = formatProgressPair(completed: min(completed, total), total: total)
      if snapshot.phase == "downloading" {
        return "Downloading 27.2 from Apple, \(pair)"
      }
      if snapshot.phase == "copying" {
        return "Copying setup files, \(pair)"
      }
    }
    if snapshot.isUndo {
      switch snapshot.phase {
      case "restoring": return "Restoring your previous startup disk"
      case "removing": return "Removing Omarchy 27.2"
      case "growing": return "Returning space to macOS"
      case "cleaning": return "Cleaning up upgrade records"
      default: return "Undoing the 27.2 upgrade"
      }
    }
    switch snapshot.phase {
    case "resizing": return "Making 6 GB of space from macOS"
    case "creating": return "Creating the Omarchy 27.2 startup area"
    case "downloading": return "Downloading 27.2 from Apple"
    case "decrypting": return "Unpacking 27.2 system files"
    case "copying": return "Copying setup files"
    case "finishing": return "Preparing Omarchy 27.2 for Recovery"
    default: return "Preparing firmware 27.2"
    }
  }

  static func workingHeading(for action: OmarchyFirmwareUpgradeAction) -> String {
    switch action {
    case .prepare, .postRecovery: return "Preparing Firmware 27.2"
    case .undo: return "Undoing 27.2 Upgrade"
    case .restoreDefault: return "Restoring Startup Disk"
    }
  }

  static func errorHeadline(for action: OmarchyFirmwareUpgradeAction) -> String {
    switch action {
    case .prepare, .postRecovery: return "Couldn’t Prepare Upgrade"
    case .undo: return "Couldn’t Undo Upgrade"
    case .restoreDefault: return "Couldn’t Restore Startup Disk"
    }
  }

  static func initialProgressSnapshot(
    for action: OmarchyFirmwareUpgradeAction
  ) -> FirmwareUpgradeProgressSnapshot {
    switch action {
    case .prepare, .postRecovery:
      return FirmwareUpgradeProgressSnapshot(
        isUndo: false, stepIndex: 0, totalSteps: 4, phase: "resizing")
    case .undo:
      return FirmwareUpgradeProgressSnapshot(
        isUndo: true, stepIndex: 0, totalSteps: 3, phase: "removing")
    case .restoreDefault:
      return FirmwareUpgradeProgressSnapshot(
        isUndo: true, stepIndex: 0, totalSteps: 1, phase: "restoring")
    }
  }

  static func fallbackSnapshot(
    from raw: String, action: OmarchyFirmwareUpgradeAction
  ) -> FirmwareUpgradeProgressSnapshot {
    if let decoded = FirmwareUpgradeProgressSnapshot.decode(raw) {
      return decoded
    }
    let lower = raw.lowercased()
    switch action {
    case .restoreDefault:
      return FirmwareUpgradeProgressSnapshot(
        isUndo: true, stepIndex: 0, totalSteps: 1, phase: "restoring")
    case .undo:
      if lower.contains("restoring") {
        return FirmwareUpgradeProgressSnapshot(
          isUndo: true, stepIndex: 0, totalSteps: 3, phase: "restoring")
      }
      if lower.contains("removing") {
        return FirmwareUpgradeProgressSnapshot(
          isUndo: true, stepIndex: 0, totalSteps: 3, phase: "removing")
      }
      if lower.contains("returning") || lower.contains("growing") {
        return FirmwareUpgradeProgressSnapshot(
          isUndo: true, stepIndex: 1, totalSteps: 3, phase: "growing")
      }
      if lower.contains("retiring") {
        return FirmwareUpgradeProgressSnapshot(
          isUndo: true, stepIndex: 2, totalSteps: 3, phase: "cleaning")
      }
      return FirmwareUpgradeProgressSnapshot(
        isUndo: true, stepIndex: 0, totalSteps: 3, phase: "removing")
    case .prepare, .postRecovery:
      if lower.contains("resizing") {
        return FirmwareUpgradeProgressSnapshot(
          isUndo: false, stepIndex: 0, totalSteps: 4, phase: "resizing")
      }
      if lower.contains("creating") {
        return FirmwareUpgradeProgressSnapshot(
          isUndo: false, stepIndex: 1, totalSteps: 4, phase: "creating")
      }
      if lower.contains("installing") || lower.contains("downloading") {
        return FirmwareUpgradeProgressSnapshot(
          isUndo: false, stepIndex: 2, totalSteps: 4, phase: "downloading")
      }
      if lower.contains("arming") {
        return FirmwareUpgradeProgressSnapshot(
          isUndo: false, stepIndex: 3, totalSteps: 4, phase: "finishing")
      }
      return FirmwareUpgradeProgressSnapshot(
        isUndo: false, stepIndex: 0, totalSteps: 4, phase: "resizing")
    }
  }

  static func plainError(
    rawMessage: String,
    rawGuidance: [String] = [],
    diskChanged: Bool,
    canUndo: Bool,
    action: OmarchyFirmwareUpgradeAction
  ) -> PlainErrorDisplay {
    let combined = ([rawMessage] + rawGuidance).joined(separator: " ")
    let lower = combined.lowercased()
    let headline = errorHeadline(for: action)
    let defaultSafety =
      diskChanged
      ? "Your current Omarchy and all your files are still intact."
      : "Nothing was changed on your disk."

    if lower.contains("missing omarchy/upgrade-272-ready.json")
      || lower.contains("has not finished updating for 27.2")
    {
      return PlainErrorDisplay(
        headline: headline,
        whatHappened: "Omarchy hasn’t finished preparing for firmware 27.2 yet.",
        safety: "Nothing was changed on your disk.",
        nextStep:
          "Start Omarchy, finish the update to 27.2, restart once, then open Upgrade Firmware in macOS again."
      )
    }

    if lower.contains("already removed during an earlier undo") {
      return PlainErrorDisplay(
        headline: headline,
        whatHappened:
          "Omarchy 27.2 was removed earlier, but macOS hasn’t reclaimed the space yet.",
        safety: "Your current Omarchy and all your files are untouched.",
        nextStep:
          "Click Undo Upgrade to finish returning the space to macOS. Do not use Remove Omarchy unless you want to delete all of Omarchy and its files."
      )
    }

    if lower.contains("partly built") || lower.contains("unexpectedly empty") {
      return PlainErrorDisplay(
        headline: headline,
        whatHappened:
          "An earlier upgrade stopped partway and left an incomplete Omarchy 27.2 area.",
        safety: "Your current Omarchy and all your files are untouched.",
        nextStep:
          "Click Undo Upgrade to remove only Omarchy 27.2 and return its space to macOS, then try again. Do not use Remove Omarchy unless you want to delete all of Omarchy and its files."
      )
    }

    if lower.contains("trapped space") || lower.contains("smaller than its partition") {
      return PlainErrorDisplay(
        headline: headline,
        whatHappened:
          "macOS has unused space trapped inside its partition from an earlier interrupted resize.",
        safety: "Your current Omarchy and all your files were not touched.",
        nextStep:
          "Restart macOS and run Disk Utility First Aid before trying again. Do not use Remove Omarchy unless you want to delete all of Omarchy and its files."
      )
    }

    if lower.contains("-69606") || lower.contains("pinned blocks") {
      return PlainErrorDisplay(
        headline: headline,
        whatHappened: "macOS couldn’t resize its disk while files or snapshots were in use.",
        safety: defaultSafety,
        nextStep: "Restart macOS, close other apps, and click Check Again."
      )
    }

    if lower.contains("not enough free space")
      || lower.contains("not enough movable free space")
      || lower.contains("not enough space")
    {
      return PlainErrorDisplay(
        headline: headline,
        whatHappened: "macOS doesn’t have enough free space right now to prepare the upgrade.",
        safety: "Nothing was changed on your disk.",
        nextStep: "Free up space on macOS, restart your Mac, and try again."
      )
    }

    if lower.contains("unallocated free space already sits") {
      return PlainErrorDisplay(
        headline: headline,
        whatHappened: "There is already unused space right after macOS on your disk.",
        safety: "Nothing was changed on your disk.",
        nextStep:
          "Check your disk layout before trying again so macOS isn’t shrunk twice. Note: Remove Omarchy deletes all of Omarchy and its files."
      )
    }

    if lower.contains("not eligible") || lower.contains("not on the approved list")
      || lower.contains("unsupported or unknown chip")
    {
      return PlainErrorDisplay(
        headline: headline,
        whatHappened: "This Mac model isn’t eligible for the firmware 27.2 upgrade.",
        safety: "Nothing was changed on your disk.",
        nextStep: "You can close this window and keep using Omarchy as usual."
      )
    }

    if lower.contains("update macos to 27.2") {
      return PlainErrorDisplay(
        headline: headline,
        whatHappened: "This Mac needs macOS 27.2 or later before upgrading Omarchy firmware.",
        safety: "Nothing was changed on your disk.",
        nextStep:
          "Update macOS in System Settings, then reopen \(InstallerProductIdentity.appName)."
      )
    }

    if lower.contains("already on firmware") {
      return PlainErrorDisplay(
        headline: "Already Up to Date",
        whatHappened: "Omarchy is already running on firmware 27.2 or newer.",
        safety: "Nothing was changed on your disk.",
        nextStep: "No upgrade is needed. You can close this window."
      )
    }

    if lower.contains("disk resize is currently running")
      || lower.contains("another macos apfs disk resize")
      || lower.contains("another macos disk resize")
    {
      return PlainErrorDisplay(
        headline: headline,
        whatHappened: "Another disk operation is already running on this Mac.",
        safety: "Nothing was changed on your disk.",
        nextStep: "Wait for it to finish, then click Check Again."
      )
    }

    if lower.contains("restore image") || lower.contains("timed out checking apple")
      || lower.contains("could not reach apple")
    {
      return PlainErrorDisplay(
        headline: headline,
        whatHappened: "Couldn’t reach Apple’s firmware 27.2 download.",
        safety: defaultSafety,
        nextStep: "Check your internet connection and click Check Again."
      )
    }

    if lower.contains("approved by recovery") {
      return PlainErrorDisplay(
        headline: headline,
        whatHappened:
          "Omarchy 27.2 has already been approved in Recovery and can’t be undone here.",
        safety: "Nothing was changed on your disk.",
        nextStep: "Close this window. Restart to use Omarchy on 27.2."
      )
    }

    if lower.contains("only omarchy startup area left") {
      return PlainErrorDisplay(
        headline: headline,
        whatHappened:
          "Omarchy 27.2 is the only Omarchy startup area left on this Mac, so Undo stopped safely.",
        safety: "Nothing was changed on your disk.",
        nextStep:
          "Close this window. If you want to delete all of Omarchy and its files, use Remove Omarchy."
      )
    }

    if lower.contains("stage 1") || lower.contains("stage 2") || lower.contains("uki")
      || lower.contains("limine") || lower.contains("vendorfw")
      || lower.contains("upgrade-272-ready.json")
    {
      return PlainErrorDisplay(
        headline: headline,
        whatHappened: "The Omarchy 27.2 update files on your Mac aren’t complete or don’t match.",
        safety: "Nothing was changed on your disk.",
        nextStep:
          "Start Omarchy, finish the update to 27.2, restart once, then try again."
      )
    }

    if lower.contains("recovery template") || lower.contains("recovery bundle")
      || lower.contains("code-signing requirement")
    {
      return PlainErrorDisplay(
        headline: headline,
        whatHappened: "The installer helper needs to be reinstalled before continuing.",
        safety: "Nothing was changed on your disk.",
        nextStep: "Close this window, reinstall \(InstallerProductIdentity.appName), and try again."
      )
    }

    if lower.contains("un-journaled") || lower.contains("single existing omarchy installation") {
      return PlainErrorDisplay(
        headline: headline,
        whatHappened: "Couldn’t confirm a single existing Omarchy installation on this disk.",
        safety: "Nothing was changed on your disk.",
        nextStep:
          "Check your disk partitions before trying again. Note: Remove Omarchy deletes all of Omarchy and its files."
      )
    }

    if lower.contains("no unfinished 27.2 upgrade record") {
      return PlainErrorDisplay(
        headline: headline,
        whatHappened: "There is no unfinished 27.2 upgrade to undo.",
        safety: "Nothing was changed on your disk.",
        nextStep: "You can close this window."
      )
    }

    let cleaned = scrubJargon(rawMessage)
    let fallbackWhat: String
    if cleaned.isEmpty {
      switch action {
      case .prepare, .postRecovery:
        fallbackWhat = "The firmware upgrade stopped before finishing."
      case .undo:
        fallbackWhat = "Undo stopped before finishing."
      case .restoreDefault:
        fallbackWhat = "Restoring your previous startup disk stopped before finishing."
      }
    } else {
      fallbackWhat = cleaned
    }
    let fallbackNext: String
    if canUndo && action != .restoreDefault {
      fallbackNext =
        "Click Check Again to continue, or click Undo Upgrade to remove only Omarchy 27.2 and return its space to macOS."
    } else if action == .undo || action == .restoreDefault {
      fallbackNext = "Click Check Again to retry, or close this window."
    } else {
      fallbackNext = "Click Check Again, or restart macOS and try again."
    }
    return PlainErrorDisplay(
      headline: headline,
      whatHappened: fallbackWhat,
      safety: defaultSafety,
      nextStep: fallbackNext
    )
  }

  /// Defensive scrubber ensuring no internal jargon or file path leaks to the UI.
  static func scrubJargon(_ raw: String) -> String {
    var s = cleanFirmwareVersion(raw)
    let replacements: [(String, String)] = [
      (#"/[A-Za-z0-9._/\-]+\.[A-Za-z0-9]+"#, "the upgrade files"),
      (#"\bomarchy/[A-Za-z0-9._/\-]+"#, "the upgrade files"),
      (#"\b[A-Za-z0-9._\-]+\.(json|plist|bin|macho|icns|sh)\b"#, "an upgrade file"),
      (#"\bAppleStubBuilder\b"#, "the installer"),
      (#"\bMach-O\b"#, "startup"),
      (#"\bStage\s*1\b"#, "startup"),
      (#"\bStage\s*2\b"#, "startup"),
      (#"\bboot\.bin\b"#, "startup file"),
      (#"\bRecovery policy\b"#, "Recovery setup"),
      (#"\bpolicy\b"#, "setup"),
      (#"\barming\b"#, "preparing"),
      (#"\barmed\b"#, "prepared"),
      (#"\barm\b"#, "prepare"),
      (#"\bcarving\b"#, "setting aside"),
      (#"\bcarves\b"#, "uses"),
      (#"\bcarve\b"#, "use"),
      (#"\bpersonalizing\b"#, "setting up"),
      (#"\bpersonalizes\b"#, "sets up"),
      (#"\bpersonalize\b"#, "set up"),
      (#"\bstubs\b"#, "startup areas"),
      (#"\bstub\b"#, "startup area"),
    ]
    for (pattern, replacement) in replacements {
      s = s.replacingOccurrences(
        of: pattern, with: replacement, options: [.regularExpression, .caseInsensitive])
    }
    s = s.replacingOccurrences(of: #"\s{2,}"#, with: " ", options: .regularExpression)
    return s.trimmingCharacters(in: .whitespacesAndNewlines)
  }
}

/// Monotonic progress tracker using measured transfer bytes and completed steps.
/// Holds steady with elapsed time on unmeasurable steps and never reaches 100%
/// before completion.
struct UpgradeProgressTracker: Equatable, Sendable {
  static let maximumInFlightFraction: Double = 0.98
  static let minimumSpeedMeasurementSeconds: TimeInterval = 3.0

  private(set) var current: FirmwareUpgradeProgressSnapshot
  private(set) var displayedFraction: Double = 0
  private(set) var stepStartedAt: Date
  private(set) var transferPhase: String?
  private(set) var transferTotalBytes: UInt64?
  private(set) var transferStartedAt: Date?
  private(set) var transferStartBytes: UInt64 = 0

  init(initial: FirmwareUpgradeProgressSnapshot, startedAt: Date = Date()) {
    self.current = initial
    self.stepStartedAt = startedAt
    self.displayedFraction = min(
      Self.maximumInFlightFraction, Self.rawFraction(for: initial) ?? 0)
    if let completed = initial.bytesCompleted, let total = initial.bytesTotal, total > 0 {
      self.transferPhase = initial.phase
      self.transferTotalBytes = total
      self.transferStartedAt = startedAt
      self.transferStartBytes = completed
    }
  }

  mutating func update(with snapshot: FirmwareUpgradeProgressSnapshot, at now: Date = Date()) {
    let phaseChanged = snapshot.phase != current.phase || snapshot.stepIndex != current.stepIndex
    if phaseChanged {
      stepStartedAt = now
    }
    if let completed = snapshot.bytesCompleted, let total = snapshot.bytesTotal, total > 0 {
      if transferPhase != snapshot.phase || transferTotalBytes != total
        || completed < transferStartBytes
      {
        transferPhase = snapshot.phase
        transferTotalBytes = total
        transferStartedAt = now
        transferStartBytes = completed
      }
    } else {
      transferPhase = nil
      transferTotalBytes = nil
      transferStartedAt = nil
      transferStartBytes = 0
    }
    current = snapshot
    // Strictly monotonic and capped below 100% until completion!
    if let candidate = Self.rawFraction(for: snapshot) {
      displayedFraction = min(Self.maximumInFlightFraction, max(displayedFraction, candidate))
    }
  }

  var stepLine: String {
    UpgradeSheetCopy.plainProgressLine(for: current)
  }

  var hasMeasurableBytes: Bool {
    guard let completed = current.bytesCompleted, let total = current.bytesTotal else {
      return false
    }
    return total > 0 && completed <= total
  }

  /// Returns a measured time-remaining string ONLY when real byte throughput
  /// has been measured for at least `minimumSpeedMeasurementSeconds`.
  func measuredRemainingText(at now: Date) -> String? {
    guard let completed = current.bytesCompleted,
      let total = current.bytesTotal,
      total > completed,
      let started = transferStartedAt,
      completed > transferStartBytes
    else { return nil }
    let dt = now.timeIntervalSince(started)
    guard dt >= Self.minimumSpeedMeasurementSeconds else { return nil }
    let speed = Double(completed - transferStartBytes) / dt
    guard speed > 0 else { return nil }
    let remainingSeconds = Double(total - completed) / speed
    guard remainingSeconds.isFinite, remainingSeconds >= 0 else { return nil }
    if remainingSeconds < 60 {
      return "Less than a minute remaining"
    }
    let minutes = max(1, Int(ceil(remainingSeconds / 60)))
    return "About \(minutes) min remaining"
  }

  func secondaryStatusText(at now: Date) -> String {
    if let remaining = measuredRemainingText(at: now) {
      return remaining
    }
    let elapsed = max(0, now.timeIntervalSince(stepStartedAt))
    return PlainLanguage.elapsedTime(elapsed)
  }

  private static func rawFraction(for s: FirmwareUpgradeProgressSnapshot) -> Double? {
    if s.isUndo {
      switch s.phase {
      case "restoring": return 0.05
      case "removing": return 0.25
      case "growing": return 0.65
      case "cleaning": return 0.90
      default: return nil
      }
    }
    switch s.phase {
    case "resizing":
      return 0.0
    case "creating":
      return 0.10
    case "downloading":
      if let c = s.bytesCompleted, let t = s.bytesTotal, t > 0 {
        let ratio = min(1.0, max(0.0, Double(c) / Double(t)))
        return 0.15 + 0.65 * ratio
      }
      return 0.15
    case "decrypting":
      // Unmeasurable step: return nil so the bar stays exactly where it is!
      return nil
    case "copying":
      if let c = s.bytesCompleted, let t = s.bytesTotal, t > 0 {
        let ratio = min(1.0, max(0.0, Double(c) / Double(t)))
        return 0.80 + 0.08 * ratio
      }
      return 0.80
    case "finishing":
      return 0.90
    case "restoring":
      return 0.95
    default:
      return nil
    }
  }
}

#if DEBUG
  enum UpgradeSheetPreviewState: String, CaseIterable {
    case plan = "1-plan"
    case planDetails = "2-plan-details"
    case password = "3-password"
    case progressDownload = "4-progress-download"
    case progressElapsed = "4b-progress-elapsed"
    case ready = "5-ready"
    case error = "6-error"
    case undo = "7-undo"
    case helperPassword = "8-helper-password"
  }
#endif

/// Guided, single-screen macOS sheet for preparing or undoing the macOS 27.2
/// firmware upgrade. Plain language throughout; fits without scrolling.
struct OmarchyFirmwareUpgradeSheet: View {
  enum Mode: Equatable {
    case checking
    case helperPassword(reenabling: Bool, error: String?)
    case plan(OmarchyFirmwareUpgradeTicket)
    case password(OmarchyFirmwareUpgradeTicket, error: String?)
    case undoConfirm(OmarchyFirmwareUpgradeTicket)
    case working(action: OmarchyFirmwareUpgradeAction, tracker: UpgradeProgressTracker)
    case ready
    case undoDone
    case error(
      UpgradeSheetCopy.PlainErrorDisplay, canRetry: Bool, action: OmarchyFirmwareUpgradeAction)
  }

  let isSimulation: Bool
  let initialAction: OmarchyFirmwareUpgradeAction
  let onBusyChanged: (Bool) -> Void
  let onClose: () -> Void
  let onReadyForRecovery: () -> Void
  let onUpgradeUndone: () -> Void
  let onDefaultRestored: () -> Void

  @State private var mode: Mode = .checking
  @State private var showDetails = false
  @State private var username = NSUserName()
  @State private var password = ""
  @State private var canUndo = false
  @State private var diskChanged = false
  @State private var shutdownMessage: String?
  @State private var client: AuthenticatedEngineXPCSubmitter?
  private let preloaded: Bool

  init(
    isSimulation: Bool,
    initialAction: OmarchyFirmwareUpgradeAction = .prepare,
    onBusyChanged: @escaping (Bool) -> Void,
    onClose: @escaping () -> Void,
    onReadyForRecovery: @escaping () -> Void = {},
    onUpgradeUndone: @escaping () -> Void = {},
    onDefaultRestored: @escaping () -> Void = {}
  ) {
    self.isSimulation = isSimulation
    self.initialAction = initialAction
    self.onBusyChanged = onBusyChanged
    self.onClose = onClose
    self.onReadyForRecovery = onReadyForRecovery
    self.onUpgradeUndone = onUpgradeUndone
    self.onDefaultRestored = onDefaultRestored
    self.preloaded = false
  }

  #if DEBUG
    init(previewState: UpgradeSheetPreviewState) {
      self.isSimulation = false
      self.initialAction = .prepare
      self.onBusyChanged = { _ in }
      self.onClose = {}
      self.onReadyForRecovery = {}
      self.onUpgradeUndone = {}
      self.onDefaultRestored = {}
      self.preloaded = true
      _username = State(initialValue: "jane")
      switch previewState {
      case .plan:
        _mode = State(initialValue: .plan(Self.samplePrepareTicket(isResume: false)))
        _showDetails = State(initialValue: false)
        _canUndo = State(initialValue: false)
      case .planDetails:
        _mode = State(initialValue: .plan(Self.samplePrepareTicket(isResume: false)))
        _showDetails = State(initialValue: true)
        _canUndo = State(initialValue: false)
      case .password:
        _mode = State(
          initialValue: .password(Self.samplePrepareTicket(isResume: false), error: nil))
        _canUndo = State(initialValue: false)
      case .progressDownload:
        let started = Date().addingTimeInterval(-36)
        var tracker = UpgradeProgressTracker(
          initial: FirmwareUpgradeProgressSnapshot(
            isUndo: false, stepIndex: 2, totalSteps: 4, phase: "downloading",
            bytesCompleted: 0, bytesTotal: 3_400_000_000),
          startedAt: started)
        tracker.update(
          with: FirmwareUpgradeProgressSnapshot(
            isUndo: false, stepIndex: 2, totalSteps: 4, phase: "downloading",
            bytesCompleted: 1_200_000_000, bytesTotal: 3_400_000_000),
          at: Date())
        _mode = State(initialValue: .working(action: .prepare, tracker: tracker))
      case .progressElapsed:
        let started = Date().addingTimeInterval(-42)
        var tracker = UpgradeProgressTracker(
          initial: FirmwareUpgradeProgressSnapshot(
            isUndo: false, stepIndex: 2, totalSteps: 4, phase: "downloading",
            bytesCompleted: 3_400_000_000, bytesTotal: 3_400_000_000),
          startedAt: started.addingTimeInterval(-90))
        tracker.update(
          with: FirmwareUpgradeProgressSnapshot(
            isUndo: false, stepIndex: 2, totalSteps: 4, phase: "decrypting"),
          at: started)
        _mode = State(initialValue: .working(action: .prepare, tracker: tracker))
      case .ready:
        _mode = State(initialValue: .ready)
      case .error:
        _mode = State(
          initialValue: .error(
            UpgradeSheetCopy.plainError(
              rawMessage:
                "“Omarchy 27.2” was partly built during an earlier interrupted run and cannot be overwritten in place.",
              diskChanged: true,
              canUndo: true,
              action: .prepare),
            canRetry: true,
            action: .prepare))
        _canUndo = State(initialValue: true)
      case .undo:
        _mode = State(initialValue: .undoConfirm(Self.sampleUndoTicket()))
        _canUndo = State(initialValue: true)
      case .helperPassword:
        _mode = State(initialValue: .helperPassword(reenabling: false, error: nil))
      }
    }

    static func samplePrepareTicket(isResume: Bool) -> OmarchyFirmwareUpgradeTicket {
      OmarchyFirmwareUpgradeTicket(
        id: UUID(),
        action: .prepare,
        mode: .sharedESP,
        isResume: isResume,
        canUndo: isResume,
        boardTarget: "J514m",
        chip: "t6034",
        macOSVersion: "27.3.1",
        currentOmarchyFirmware: "14.8.3 (stub)",
        macOSName: "Macintosh HD",
        oldStubName: "Omarchy",
        spaceRequiredBytes: isResume ? 0 : 6_000_000_000,
        macOSBytesBefore: 543_660_000_000,
        macOSBytesAfter: 537_660_000_000,
        plannedChanges: [],
        untouchedGuarantees: [],
        handoffInstructions: [],
        summary: isResume
          ? "Found an unfinished 27.2 upgrade."
          : "Found “Omarchy” on firmware 14.8.3 (stub)."
      )
    }

    static func sampleUndoTicket() -> OmarchyFirmwareUpgradeTicket {
      OmarchyFirmwareUpgradeTicket(
        id: UUID(),
        action: .undo,
        mode: .sharedESP,
        isResume: true,
        canUndo: false,
        boardTarget: "J514m",
        chip: "t6034",
        macOSVersion: "27.3.1",
        currentOmarchyFirmware: "14.8.3 (stub)",
        macOSName: "Macintosh HD",
        oldStubName: "Omarchy",
        spaceRequiredBytes: 6_000_000_000,
        macOSBytesBefore: 537_660_000_000,
        macOSBytesAfter: 543_660_000_000,
        plannedChanges: [
          OmarchyFirmwareUpgradeChange(
            title: "Remove only “Omarchy 27.2”", detail: "", bytes: 6_000_000_000)
        ],
        untouchedGuarantees: [],
        handoffInstructions: [],
        summary: "Removes only Omarchy 27.2."
      )
    }
  #endif

  private var isBusy: Bool {
    switch mode {
    case .checking, .working: true
    default: false
    }
  }

  private var heading: String {
    switch mode {
    case .checking: return "Upgrade Firmware to 27.2"
    case .helperPassword(let reenabling, _):
      return reenabling ? "Re-enable Installer Helper" : "Update Installer Helper"
    case .plan: return "Upgrade Firmware to 27.2"
    case .password(let ticket, _):
      if ticket.action == .undo { return "Undo 27.2 Upgrade" }
      if ticket.action == .restoreDefault { return "Restore Startup Disk" }
      return "Upgrade Firmware to 27.2"
    case .undoConfirm: return "Undo 27.2 Upgrade"
    case .working(let action, _): return UpgradeSheetCopy.workingHeading(for: action)
    case .ready: return PlainLanguage.recoveryHeadline
    case .undoDone:
      return initialAction == .restoreDefault ? "Startup Disk Restored" : "Upgrade Undone"
    case .error(let display, _, _): return display.headline
    }
  }

  var body: some View {
    VStack(spacing: 0) {
      VStack(alignment: .leading, spacing: Space.m) {
        Text(heading)
          .font(OmarchyTheme.sheetTitle)
          .foregroundStyle(OmarchyTheme.text)
          .fixedSize(horizontal: false, vertical: true)

        content
      }
      .frame(maxWidth: .infinity, alignment: .leading)
      .padding(.horizontal, Space.xl)
      .padding(.vertical, Space.xl)

      Divider()

      footer
        .padding(.horizontal, Space.xl)
        .padding(.vertical, Space.m)
    }
    .frame(width: 460)
    .fixedSize(horizontal: false, vertical: true)
    .omarchyTypography()
    .foregroundStyle(OmarchyTheme.text)
    .background(OmarchyTheme.window)
    .interactiveDismissDisabled(isBusy)
    .task {
      guard !preloaded else { return }
      switch initialAction {
      case .undo:
        await scanUndo()
      case .restoreDefault:
        await scanRestoreDefault()
      default:
        await scan()
      }
    }
    .onChange(of: isBusy) { _, value in onBusyChanged(value) }
    .onDisappear { password = "" }
  }

  @ViewBuilder
  private var content: some View {
    switch mode {
    case .checking:
      ProgressTrack(fraction: nil)
      Text("Checking this Mac…")
        .font(OmarchyTheme.detail)
        .foregroundStyle(OmarchyTheme.secondaryText)

    case .helperPassword(let reenabling, let error):
      Text(
        reenabling
          ? "\(InstallerProductIdentity.appName)’s helper was turned off in Login Items. Enter your macOS administrator password to turn it back on."
          : "Enter your macOS administrator password so \(InstallerProductIdentity.appName) can update its helper and check your disk."
      )
      .font(OmarchyTheme.detail)
      .foregroundStyle(OmarchyTheme.secondaryText)
      .fixedSize(horizontal: false, vertical: true)

      credentialFields(error: error)

    case .plan(let ticket):
      Text(UpgradeSheetCopy.planSubtitle(for: ticket))
        .font(OmarchyTheme.detail)
        .foregroundStyle(OmarchyTheme.secondaryText)
        .fixedSize(horizontal: false, vertical: true)

      VStack(alignment: .leading, spacing: Space.s) {
        ForEach(UpgradeSheetCopy.planBullets(for: ticket), id: \.self) { bullet in
          HStack(alignment: .firstTextBaseline, spacing: Space.s) {
            Text("•")
              .foregroundStyle(OmarchyTheme.accent)
            Text(bullet)
              .font(OmarchyTheme.body)
              .foregroundStyle(OmarchyTheme.text)
              .fixedSize(horizontal: false, vertical: true)
          }
        }
      }
      .padding(.vertical, Space.xxs)

      DisclosureGroup("Details", isExpanded: $showDetails) {
        VStack(alignment: .leading, spacing: Space.s) {
          FactGrid(rows: UpgradeSheetCopy.detailsRows(for: ticket), labelWidth: 96)
          Text(UpgradeSheetCopy.detailsStartupNote)
            .font(OmarchyTheme.caption)
            .foregroundStyle(OmarchyTheme.secondaryText)
            .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.top, Space.xs)
      }
      .font(OmarchyTheme.caption.weight(.medium))
      .foregroundStyle(OmarchyTheme.secondaryText)

    case .password(let ticket, let error):
      Text(
        ticket.action == .undo
          ? "Enter your macOS administrator password to restore your previous startup disk and remove only \(ticket.upgradeStubName)."
          : (ticket.action == .restoreDefault
            ? "Enter your macOS administrator password to restore your previous startup disk without deleting \(ticket.upgradeStubName)."
            : "Enter your macOS administrator password to start preparing firmware 27.2.")
      )
      .font(OmarchyTheme.detail)
      .foregroundStyle(OmarchyTheme.secondaryText)
      .fixedSize(horizontal: false, vertical: true)

      credentialFields(error: error)

    case .undoConfirm(let ticket):
      let undo = UpgradeSheetCopy.undoDisplay(for: ticket)
      Text(undo.summary)
        .font(OmarchyTheme.detail)
        .foregroundStyle(OmarchyTheme.secondaryText)
        .fixedSize(horizontal: false, vertical: true)

      Panel {
        VStack(alignment: .leading, spacing: Space.s) {
          Text("What will be removed")
            .font(OmarchyTheme.caption.weight(.semibold))
            .foregroundStyle(OmarchyTheme.text)
          ForEach(undo.whatGoes, id: \.self) { line in
            bulletRow(line)
          }

          Divider().padding(.vertical, Space.xxs)

          Text("What stays")
            .font(OmarchyTheme.caption.weight(.semibold))
            .foregroundStyle(OmarchyTheme.text)
          ForEach(undo.whatStays, id: \.self) { line in
            bulletRow(line)
          }
        }
      }

      Text(undo.removeWarning)
        .font(OmarchyTheme.caption)
        .foregroundStyle(OmarchyTheme.secondaryText)
        .fixedSize(horizontal: false, vertical: true)

    case .working(_, let tracker):
      TimelineView(.periodic(from: tracker.stepStartedAt, by: 1)) { context in
        VStack(alignment: .leading, spacing: Space.s) {
          ProgressTrack(fraction: tracker.displayedFraction)

          Text(tracker.stepLine)
            .font(OmarchyTheme.body)
            .foregroundStyle(OmarchyTheme.text)
            .fixedSize(horizontal: false, vertical: true)

          HStack {
            Text(tracker.secondaryStatusText(at: context.date))
              .monospacedDigit()
            Spacer(minLength: Space.s)
            Text("Keep your Mac on.")
          }
          .font(OmarchyTheme.caption)
          .foregroundStyle(OmarchyTheme.secondaryText)
        }
      }

    case .ready:
      VStack(alignment: .leading, spacing: Space.s) {
        ForEach(UpgradeSheetCopy.readySteps) { step in
          RecoveryStepRow(step: step)
        }
      }

      Text(UpgradeSheetCopy.readyChangedMindNote)
        .font(OmarchyTheme.caption)
        .foregroundStyle(OmarchyTheme.secondaryText)
        .fixedSize(horizontal: false, vertical: true)

      if let shutdownMessage {
        CautionCallout(text: shutdownMessage)
      }

    case .undoDone:
      Text(
        initialAction == .restoreDefault
          ? "Your previous startup disk is restored. Your Mac will start normally again; Omarchy 27.2 stays on disk if you want to finish or undo later."
          : "Removed only Omarchy 27.2 and returned the space to macOS. Your current Omarchy and all your files were not touched."
      )
      .font(OmarchyTheme.detail)
      .foregroundStyle(OmarchyTheme.secondaryText)
      .fixedSize(horizontal: false, vertical: true)

    case .error(let display, _, _):
      VStack(alignment: .leading, spacing: Space.s) {
        Text(display.whatHappened)
          .font(OmarchyTheme.body)
          .foregroundStyle(OmarchyTheme.text)
          .fixedSize(horizontal: false, vertical: true)

        Text(display.safety)
          .font(OmarchyTheme.detail)
          .foregroundStyle(OmarchyTheme.secondaryText)
          .fixedSize(horizontal: false, vertical: true)

        CautionCallout(text: display.nextStep)
      }
    }
  }

  @ViewBuilder
  private func bulletRow(_ text: String) -> some View {
    HStack(alignment: .firstTextBaseline, spacing: Space.s) {
      Text("•")
        .foregroundStyle(OmarchyTheme.accent)
      Text(text)
        .font(OmarchyTheme.detail)
        .foregroundStyle(OmarchyTheme.secondaryText)
        .fixedSize(horizontal: false, vertical: true)
    }
  }

  @ViewBuilder
  private func credentialFields(error: String?) -> some View {
    VStack(alignment: .leading, spacing: Space.s) {
      FormField(label: "macOS administrator account") {
        TextField("", text: $username)
          .textFieldStyle(.roundedBorder)
          .autocorrectionDisabled()
      }
      FormField(label: PlainLanguage.authorizePasswordLabel) {
        SecureField("", text: $password)
          .textFieldStyle(.roundedBorder)
          .privacySensitive()
      }
      if let error {
        Text(error)
          .font(OmarchyTheme.caption)
          .foregroundStyle(OmarchyTheme.danger)
          .fixedSize(horizontal: false, vertical: true)
      }
    }
  }

  @ViewBuilder
  private var footer: some View {
    HStack(spacing: Space.s) {
      switch mode {
      case .checking, .working:
        Spacer(minLength: 0)
        Button("Close") {
          password = ""
          onClose()
        }
        .omarchySecondaryButton(size: .large)
        .disabled(true)

      case .helperPassword(let reenabling, _):
        Spacer(minLength: 0)
        Button("Cancel") {
          password = ""
          onClose()
        }
        .omarchySecondaryButton(size: .large)
        .keyboardShortcut(.cancelAction)

        Button("Continue") {
          Task { await setupHelperAndScan(reenabling: reenabling) }
        }
        .omarchyPrimaryButton(size: .large)
        .keyboardShortcut(.defaultAction)
        .disabled(username.isEmpty || password.isEmpty)

      case .plan(let ticket):
        if canUndo {
          Button("Undo Upgrade…") {
            Task { await scanUndo() }
          }
          .omarchySecondaryButton(size: .large)
        }
        Spacer(minLength: 0)
        Button("Cancel") {
          password = ""
          onClose()
        }
        .omarchySecondaryButton(size: .large)
        .keyboardShortcut(.cancelAction)

        Button(ticket.isResume ? "Resume" : "Upgrade") {
          if isSimulation {
            Task { await execute(ticket: ticket) }
          } else {
            password = ""
            mode = .password(ticket, error: nil)
          }
        }
        .omarchyPrimaryButton(size: .large)
        .keyboardShortcut(.defaultAction)

      case .password(let ticket, _):
        if ticket.action != .restoreDefault {
          Button("Back") {
            password = ""
            mode = ticket.action == .undo ? .undoConfirm(ticket) : .plan(ticket)
          }
          .omarchySecondaryButton(size: .large)
        }

        Spacer(minLength: 0)
        Button("Cancel") {
          password = ""
          onClose()
        }
        .omarchySecondaryButton(size: .large)
        .keyboardShortcut(.cancelAction)

        Button(
          ticket.action == .undo
            ? "Undo Upgrade"
            : (ticket.action == .restoreDefault
              ? "Restore Startup Disk"
              : (ticket.isResume ? "Resume" : "Upgrade"))
        ) {
          Task { await execute(ticket: ticket) }
        }
        .omarchyPrimaryButton(size: .large)
        .keyboardShortcut(.defaultAction)
        .disabled(!isSimulation && (username.isEmpty || password.isEmpty))

      case .undoConfirm(let ticket):
        Button("Back") {
          Task { await scan(skipHelperProbe: true) }
        }
        .omarchySecondaryButton(size: .large)

        Spacer(minLength: 0)
        Button("Cancel") {
          password = ""
          onClose()
        }
        .omarchySecondaryButton(size: .large)
        .keyboardShortcut(.cancelAction)

        Button("Undo Upgrade") {
          if isSimulation {
            Task { await execute(ticket: ticket) }
          } else {
            password = ""
            mode = .password(ticket, error: nil)
          }
        }
        .omarchyPrimaryButton(size: .large)
        .keyboardShortcut(.defaultAction)

      case .ready:
        if canUndo {
          Button("Undo Upgrade…") {
            Task { await scanUndo() }
          }
          .omarchySecondaryButton(size: .large)
        }
        Spacer(minLength: 0)
        Button(PlainLanguage.recoveryShutDown) {
          shutDownMac()
        }
        .omarchyPrimaryButton(size: .large)

      case .undoDone:
        Spacer(minLength: 0)
        Button("Close") {
          password = ""
          onClose()
        }
        .omarchyPrimaryButton(size: .large)
        .keyboardShortcut(.defaultAction)

      case .error(_, let canRetry, let action):
        if canUndo {
          Button("Undo Upgrade…") {
            Task { await scanUndo() }
          }
          .omarchySecondaryButton(size: .large)
        }
        if canRetry {
          Button("Check Again") {
            Task {
              switch action {
              case .prepare, .postRecovery: await scan()
              case .undo: await scanUndo()
              case .restoreDefault: await scanRestoreDefault()
              }
            }
          }
          .omarchySecondaryButton(size: .large)
        }
        Spacer(minLength: 0)
        Button("Close") {
          password = ""
          onClose()
        }
        .omarchyPrimaryButton(size: .large)
        .keyboardShortcut(.cancelAction)
      }
    }
  }

  // MARK: Actions

  @MainActor private func shutDownMac() {
    shutdownMessage = nil
    guard !isSimulation else {
      shutdownMessage = "Simulation mode: Shut down was not sent."
      return
    }
    let target = NSAppleEventDescriptor(bundleIdentifier: "com.apple.loginwindow")
    let event = NSAppleEventDescriptor(
      eventClass: AEEventClass(kCoreEventClass),
      eventID: AEEventID(kAEShutDown),
      targetDescriptor: target,
      returnID: AEReturnID(kAutoGenerateReturnID),
      transactionID: AETransactionID(kAnyTransactionID)
    )
    do {
      _ = try event.sendEvent(options: [.noReply], timeout: 3)
    } catch {
      shutdownMessage =
        "Your Mac couldn’t shut down automatically. Save your work, then choose Apple menu → Shut Down."
    }
  }

  @MainActor private func setupHelperAndScan(reenabling: Bool) async {
    guard !isBusy else { return }
    let authorization: MachineOwnerAuthorization
    do {
      authorization = try MachineOwnerAuthorization(
        username: username, password: Data(password.utf8))
    } catch {
      password = ""
      mode = .helperPassword(
        reenabling: reenabling, error: "Enter a valid macOS administrator account and password.")
      return
    }
    password = ""
    mode = .checking
    do {
      try await InstallerHelperSetup.ensure(
        authorization, reenablingSwitchedOff: reenabling)
    } catch EngineXPCSubmissionError.machineOwnerCredentialsRejected {
      mode = .helperPassword(
        reenabling: reenabling, error: "The macOS account or password wasn’t accepted. Try again.")
      return
    } catch {
      if error as? InstallerHelperSetupError == .switchedOff {
        mode = .helperPassword(
          reenabling: true,
          error:
            "The helper is switched off in Login Items. Enter your password to turn it back on.")
      } else {
        mode = .helperPassword(
          reenabling: reenabling,
          error: UpgradeSheetCopy.scrubJargon(PlainLanguage.removalHelperSetupMessage(for: error)))
      }
      return
    }
    await scan(skipHelperProbe: true)
  }

  @MainActor private func scan(skipHelperProbe: Bool = false) async {
    mode = .checking
    showDetails = false
    shutdownMessage = nil

    #if DEBUG
      if isSimulation {
        let preview = Self.samplePrepareTicket(isResume: false)
        canUndo = preview.canUndo
        mode = .plan(preview)
        return
      }
    #endif

    if !skipHelperProbe {
      let display = await InstallerHelperSetup.probeDisplay()
      switch display.status {
      case .current:
        break
      case .missing, .outdated:
        if InstallerHelperSetup.canInstall {
          mode = .helperPassword(reenabling: false, error: nil)
          return
        }
        mode = .error(
          UpgradeSheetCopy.PlainErrorDisplay(
            headline: "Helper Not Available",
            whatHappened:
              "\(InstallerProductIdentity.appName)’s privileged helper isn’t installed.",
            safety: "Nothing was changed on your disk.",
            nextStep:
              "Reinstall \(InstallerProductIdentity.appName) from the latest package and try again."
          ),
          canRetry: true,
          action: .prepare)
        return
      case .disabled:
        if InstallerHelperSetup.canInstall {
          mode = .helperPassword(reenabling: true, error: nil)
          return
        }
        mode = .error(
          UpgradeSheetCopy.PlainErrorDisplay(
            headline: "Helper Turned Off",
            whatHappened:
              "\(InstallerProductIdentity.appName)’s helper is turned off in Login Items.",
            safety: "Nothing was changed on your disk.",
            nextStep: "Turn it back on in System Settings → Login Items, then click Check Again."
          ),
          canRetry: true,
          action: .prepare)
        return
      case .busy:
        mode = .error(
          UpgradeSheetCopy.PlainErrorDisplay(
            headline: "Installer Busy",
            whatHappened: "Another installer operation is currently running.",
            safety: "Nothing was changed on your disk.",
            nextStep: "Wait for it to finish, then click Check Again."
          ),
          canRetry: true,
          action: .prepare)
        return
      }
    }

    do {
      let submitter = try InstallerHelperSetup.removalSubmitter()
      let reply = try await submitter.firmwareUpgrade(action: .prepare)
      client = submitter
      diskChanged = reply.diskChanged
      canUndo = reply.canUndo || (reply.ticket?.canUndo ?? false)
      if let ticket = reply.ticket {
        if ticket.waitingForRecovery {
          onReadyForRecovery()
        } else {
          mode = .plan(ticket)
        }
      } else if reply.completed {
        onReadyForRecovery()
      } else {
        mode = .error(
          UpgradeSheetCopy.plainError(
            rawMessage: reply.message,
            rawGuidance: reply.guidance,
            diskChanged: reply.diskChanged,
            canUndo: canUndo,
            action: .prepare),
          canRetry: reply.safeToRetry,
          action: .prepare)
      }
    } catch EngineXPCSubmissionError.peerCodeSigningMismatch,
      EngineXPCSubmissionError.connectionFailed
    {
      if InstallerHelperSetup.canInstall {
        mode = .helperPassword(reenabling: false, error: nil)
      } else {
        mode = .error(
          UpgradeSheetCopy.PlainErrorDisplay(
            headline: "Helper Version Mismatch",
            whatHappened:
              "The installed helper doesn’t match this version of \(InstallerProductIdentity.appName).",
            safety: "Nothing was changed on your disk.",
            nextStep: "Reinstall \(InstallerProductIdentity.appName) and try again."
          ),
          canRetry: true,
          action: .prepare)
      }
    } catch {
      mode = .error(
        UpgradeSheetCopy.PlainErrorDisplay(
          headline: "Couldn’t Check This Mac",
          whatHappened: "The installer helper couldn’t inspect your disk right now.",
          safety: "Nothing was changed on your disk.",
          nextStep: "Click Check Again, or restart macOS and try again."
        ),
        canRetry: true,
        action: .prepare)
    }
  }

  @MainActor private func scanUndo() async {
    guard !isBusy else { return }
    mode = .checking

    do {
      let submitter = try client ?? InstallerHelperSetup.removalSubmitter()
      client = submitter
      let reply = try await submitter.firmwareUpgrade(action: .undo)
      diskChanged = reply.diskChanged
      canUndo = reply.canUndo || (reply.ticket?.canUndo ?? false)
      if let ticket = reply.ticket {
        mode = .undoConfirm(ticket)
      } else if reply.completed {
        mode = .undoDone
      } else {
        mode = .error(
          UpgradeSheetCopy.plainError(
            rawMessage: reply.message,
            rawGuidance: reply.guidance,
            diskChanged: reply.diskChanged,
            canUndo: canUndo,
            action: .undo),
          canRetry: reply.safeToRetry,
          action: .undo)
      }
    } catch {
      mode = .error(
        UpgradeSheetCopy.PlainErrorDisplay(
          headline: "Couldn’t Check Upgrade",
          whatHappened: "The installer helper couldn’t check the unfinished upgrade.",
          safety: "Nothing was changed on your disk.",
          nextStep: "Close this window and try again."
        ),
        canRetry: true,
        action: .undo)
    }
  }

  @MainActor private func scanRestoreDefault() async {
    guard !isBusy else { return }
    mode = .checking

    do {
      let submitter = try client ?? InstallerHelperSetup.removalSubmitter()
      client = submitter
      let reply = try await submitter.firmwareUpgrade(action: .restoreDefault)
      canUndo = reply.canUndo || (reply.ticket?.canUndo ?? false)
      if let ticket = reply.ticket {
        mode = .password(ticket, error: nil)
      } else if reply.completed {
        onDefaultRestored()
        mode = .undoDone
      } else {
        mode = .error(
          UpgradeSheetCopy.plainError(
            rawMessage: reply.message,
            rawGuidance: reply.guidance,
            diskChanged: reply.diskChanged,
            canUndo: canUndo,
            action: .restoreDefault),
          canRetry: reply.safeToRetry,
          action: .restoreDefault)
      }
    } catch {
      mode = .error(
        UpgradeSheetCopy.PlainErrorDisplay(
          headline: "Couldn’t Restore Startup Disk",
          whatHappened: "The installer helper couldn’t check your startup disk right now.",
          safety: "Nothing was changed on your disk.",
          nextStep: "Close this window and try again."
        ),
        canRetry: true,
        action: .restoreDefault)
    }
  }

  @MainActor private func execute(ticket approved: OmarchyFirmwareUpgradeTicket) async {
    guard !isBusy else { return }
    let action = approved.action

    #if DEBUG
      if isSimulation {
        let initial =
          action == .prepare
          ? FirmwareUpgradeProgressSnapshot(
            isUndo: false, stepIndex: 2, totalSteps: 4, phase: "downloading",
            bytesCompleted: 1_200_000_000, bytesTotal: 3_400_000_000)
          : UpgradeSheetCopy.initialProgressSnapshot(for: action)
        mode = .working(action: action, tracker: UpgradeProgressTracker(initial: initial))
        try? await Task.sleep(for: .milliseconds(300))
        switch action {
        case .restoreDefault:
          onDefaultRestored()
          mode = .undoDone
        case .undo:
          onUpgradeUndone()
          mode = .undoDone
        case .prepare, .postRecovery:
          onReadyForRecovery()
        }
        return
      }
    #endif

    let authorization: MachineOwnerAuthorization
    do {
      authorization = try MachineOwnerAuthorization(
        username: username, password: Data(password.utf8))
    } catch {
      password = ""
      mode = .password(approved, error: "Enter a valid macOS administrator account and password.")
      return
    }
    password = ""

    let submitter: AuthenticatedEngineXPCSubmitter
    do {
      submitter = try client ?? InstallerHelperSetup.removalSubmitter()
      client = submitter
    } catch {
      mode = .error(
        UpgradeSheetCopy.PlainErrorDisplay(
          headline: UpgradeSheetCopy.errorHeadline(for: action),
          whatHappened: "The connection to the installer helper was lost.",
          safety: "Nothing was changed on your disk.",
          nextStep: "Click Check Again to continue safely."
        ),
        canRetry: true,
        action: action)
      return
    }

    let initialSnap = UpgradeSheetCopy.initialProgressSnapshot(for: action)
    mode = .working(action: action, tracker: UpgradeProgressTracker(initial: initialSnap))

    let progressTask = Task { @MainActor in
      while !Task.isCancelled {
        if let raw = await submitter.firmwareUpgradeProgress(), !raw.isEmpty {
          let snap = UpgradeSheetCopy.fallbackSnapshot(from: raw, action: action)
          if case .working(let workingAction, var tracker) = mode {
            tracker.update(with: snap)
            mode = .working(action: workingAction, tracker: tracker)
          }
        }
        try? await Task.sleep(nanoseconds: 500_000_000)
      }
    }
    defer { progressTask.cancel() }

    do {
      let reply = try await submitter.firmwareUpgrade(
        ticket: approved, action: action, authorization: authorization)
      progressTask.cancel()
      diskChanged = reply.diskChanged
      canUndo = reply.canUndo || (reply.ticket?.canUndo ?? false)
      if reply.completed {
        switch action {
        case .restoreDefault:
          onDefaultRestored()
          mode = .undoDone
        case .undo:
          onUpgradeUndone()
          mode = .undoDone
        case .prepare, .postRecovery:
          onReadyForRecovery()
        }
      } else if let retained = reply.ticket {
        mode = .password(
          retained, error: "The macOS account or password wasn’t accepted. Try again.")
      } else {
        mode = .error(
          UpgradeSheetCopy.plainError(
            rawMessage: reply.message,
            rawGuidance: reply.guidance,
            diskChanged: reply.diskChanged,
            canUndo: canUndo,
            action: action),
          canRetry: reply.safeToRetry,
          action: action)
      }
    } catch {
      progressTask.cancel()
      mode = .error(
        UpgradeSheetCopy.PlainErrorDisplay(
          headline: UpgradeSheetCopy.errorHeadline(for: action),
          whatHappened: "The connection to the installer helper stopped during the operation.",
          safety: "Nothing was deleted automatically. Your current Omarchy is still intact.",
          nextStep: "Click Check Again to inspect your disk and continue safely."
        ),
        canRetry: true,
        action: action)
    }
  }
}

/// Main-window finish page shown once macOS 27.2 preparation is complete
/// (and whenever the app reopens while waiting for Recovery), reusing the
/// fresh install's layout, headline, numbered steps, and graceful shutdown.
struct FirmwareUpgradeFinishPage: View {
  let shutdownMessage: String?
  let onUndo: () -> Void
  let onRestoreDefault: (() -> Void)?
  let onShutDown: () -> Void

  init(
    shutdownMessage: String?,
    onUndo: @escaping () -> Void,
    onRestoreDefault: (() -> Void)? = nil,
    onShutDown: @escaping () -> Void
  ) {
    self.shutdownMessage = shutdownMessage
    self.onUndo = onUndo
    self.onRestoreDefault = onRestoreDefault
    self.onShutDown = onShutDown
  }

  var body: some View {
    InstallerPageLayout(contentAlignment: .center, footerAlignment: .trailing) {
      VStack(spacing: Space.s + Space.xxs) {
        OmarchyWordmark()
          .frame(maxWidth: 396, maxHeight: 93)
      }
    } content: {
      VStack(alignment: .leading, spacing: Space.s) {
        Text(PlainLanguage.recoveryHeadline)
          .font(OmarchyTheme.heading)
          .padding(.bottom, Space.xs)

        ForEach(UpgradeSheetCopy.readySteps) { step in
          RecoveryStepRow(step: step)
        }

        VStack(alignment: .leading, spacing: Space.xxs) {
          Text(UpgradeSheetCopy.readyChangedMindNote)
            .font(OmarchyTheme.caption)
            .foregroundStyle(OmarchyTheme.secondaryText)
            .fixedSize(horizontal: false, vertical: true)
          if let onRestoreDefault {
            Button("Restore previous startup disk without deleting Omarchy 27.2") {
              onRestoreDefault()
            }
            .buttonStyle(.link)
            .font(OmarchyTheme.caption)
          }
        }
        .padding(.top, Space.xxs)

        if let shutdownMessage {
          CautionCallout(text: shutdownMessage)
        }
      }
    } actions: {
      HStack(spacing: Space.s + Space.xxs) {
        Button {
          onUndo()
        } label: {
          Text("Undo Upgrade")
            .frame(minWidth: 72)
        }
        .omarchySecondaryButton()

        Button {
          onShutDown()
        } label: {
          Text(PlainLanguage.recoveryShutDown)
            .frame(minWidth: 72)
        }
        .omarchyPrimaryButton()
      }
    }
    .foregroundStyle(OmarchyTheme.text)
    .background(OmarchyTheme.window)
  }
}

/// Sends the same graceful shutdown Apple Event as the Apple menu and fresh install.
@MainActor
enum FirmwareUpgradeSystemShutdown {
  static func requestGracefulShutdown() -> Bool {
    let target = NSAppleEventDescriptor(bundleIdentifier: "com.apple.loginwindow")
    let event = NSAppleEventDescriptor(
      eventClass: AEEventClass(kCoreEventClass),
      eventID: AEEventID(kAEShutDown),
      targetDescriptor: target,
      returnID: AEReturnID(kAutoGenerateReturnID),
      transactionID: AETransactionID(kAnyTransactionID)
    )
    do {
      _ = try event.sendEvent(options: [.noReply], timeout: 3)
      return true
    } catch {
      return false
    }
  }
}

#if DEBUG
  /// Renders each state of `OmarchyFirmwareUpgradeSheet` (and the main-window
  /// finish page for `5-ready`) to PNGs for layout tests.
  @MainActor
  enum UpgradeSheetShotRenderer {
    @discardableResult
    static func renderAll(to directoryPath: String) throws -> [String: CGSize] {
      let dirURL = URL(fileURLWithPath: directoryPath, isDirectory: true)
      try FileManager.default.createDirectory(at: dirURL, withIntermediateDirectories: true)
      var sizes = [String: CGSize]()
      for state in UpgradeSheetPreviewState.allCases {
        let size = try render(
          state: state, to: dirURL.appendingPathComponent("\(state.rawValue).png"))
        sizes[state.rawValue] = size
      }
      return sizes
    }

    @discardableResult
    static func render(state: UpgradeSheetPreviewState, to pngURL: URL) throws -> CGSize {
      let isMainWindow = state == .ready
      let window = NSWindow(
        contentRect: CGRect(
          x: 0, y: 0, width: isMainWindow ? 760 : 460, height: isMainWindow ? 500 : 300),
        styleMask: [.borderless],
        backing: .buffered,
        defer: false)
      window.isReleasedWhenClosed = false
      window.appearance = NSAppearance(named: .darkAqua)
      window.backgroundColor = .clear
      let hostView: NSView
      if isMainWindow {
        hostView = NSHostingView(
          rootView: FirmwareUpgradeFinishPage(
            shutdownMessage: nil, onUndo: {}, onShutDown: {}
          )
          .frame(width: 760, height: 500)
          .omarchyTypography()
          .tint(OmarchyTheme.accent)
          .environment(\.colorScheme, .dark))
      } else {
        hostView = NSHostingView(
          rootView: OmarchyFirmwareUpgradeSheet(previewState: state)
            .environment(\.colorScheme, .dark))
      }
      window.contentView = hostView
      var previous = CGSize.zero
      for _ in 0..<20 {
        hostView.layoutSubtreeIfNeeded()
        RunLoop.main.run(until: Date().addingTimeInterval(0.02))
        let size = isMainWindow ? CGSize(width: 760, height: 500) : hostView.fittingSize
        window.setContentSize(size)
        hostView.layoutSubtreeIfNeeded()
        if size == previous && size.height > 0 { break }
        previous = size
      }
      RunLoop.main.run(until: Date().addingTimeInterval(0.02))
      let finalSize = isMainWindow ? CGSize(width: 760, height: 500) : hostView.fittingSize
      let targetView = hostView.superview ?? hostView
      if let rep = targetView.bitmapImageRepForCachingDisplay(in: targetView.bounds) {
        targetView.cacheDisplay(in: targetView.bounds, to: rep)
        if let png = rep.representation(using: .png, properties: [:]) {
          try png.write(to: pngURL, options: .atomic)
        }
      }
      window.close()
      return finalSize
    }
  }
#endif
