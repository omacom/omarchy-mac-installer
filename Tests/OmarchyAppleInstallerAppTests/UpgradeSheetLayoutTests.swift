#if os(macOS)
  import AppKit
  import OmarchyAppleInstallerTrustCore
  import OmarchyInstallerUXCore
  import SwiftUI
  import XCTest
  @testable import OmarchyAppleInstallerApp

  final class UpgradeSheetLayoutTests: XCTestCase {
    private static let forbiddenJargonPatterns: [String] = [
      #"\bstub\b"#,
      #"AppleStubBuilder"#,
      #"Mach-O"#,
      #"Stage\s*1"#,
      #"boot\.bin"#,
      #"\bpolicy\b"#,
      #"\barm(ed|ing)?\b"#,
      #"\bcarv(e|es|ing)\b"#,
      #"\bpersonaliz(e|es|ing)\b"#,
      #"/Aurora/"#,
      #"omarchy/upgrade-272"#,
      #"upgrade-272-ready\.json"#,
      #"firmware-upgrade-272\.json"#,
      #"\.IAPhysicalMedia"#,
      #"SystemVersion\.plist"#,
    ]

    private func assertNoForbiddenJargon(
      _ text: String, context: String, file: StaticString = #filePath, line: UInt = #line
    ) {
      for pattern in Self.forbiddenJargonPatterns {
        let match = text.range(of: pattern, options: [.regularExpression, .caseInsensitive])
        XCTAssertNil(
          match, "\(context) contains forbidden pattern \(pattern): \(text)", file: file, line: line
        )
      }
    }

    func testPlanDetailsProgressReadyUndoAndErrorCopyHaveNoForbiddenJargon() {
      // "14.8.3 (stub)" becomes "14.8.3"
      XCTAssertEqual(UpgradeSheetCopy.cleanFirmwareVersion("14.8.3 (stub)"), "14.8.3")
      XCTAssertEqual(UpgradeSheetCopy.cleanFirmwareVersion("14.8.3 (STUB) "), "14.8.3")
      XCTAssertEqual(UpgradeSheetCopy.cleanFirmwareVersion("13.5"), "13.5")

      #if DEBUG
        let planTicket = OmarchyFirmwareUpgradeSheet.samplePrepareTicket(isResume: false)
        let planText =
          ([
            UpgradeSheetCopy.planSubtitle(for: planTicket),
            UpgradeSheetCopy.detailsStartupNote,
          ] + UpgradeSheetCopy.planBullets(for: planTicket)
          + UpgradeSheetCopy.detailsRows(for: planTicket).flatMap { [$0.label, $0.value] })
          .joined(separator: "\n")
        XCTAssertTrue(planText.contains("14.8.3 → 27.2"))
        XCTAssertFalse(planText.contains("(stub)"))
        XCTAssertTrue(planText.contains("Uses 6 GB from macOS"))
        XCTAssertTrue(planText.contains("Your current Omarchy stays as a backup"))
        XCTAssertTrue(planText.contains("You finish in Recovery with your macOS password"))
        assertNoForbiddenJargon(planText, context: "Plan & Details")

        let undoTicket = OmarchyFirmwareUpgradeSheet.sampleUndoTicket()
        let undo = UpgradeSheetCopy.undoDisplay(for: undoTicket)
        let undoText = ([undo.summary, undo.removeWarning] + undo.whatGoes + undo.whatStays)
          .joined(separator: "\n")
        XCTAssertTrue(undoText.contains("deletes all of Omarchy and its files"))
        assertNoForbiddenJargon(undoText, context: "Undo")
      #endif

      // Ready steps: 3 fresh-install RecoveryStep cards + Changed your mind line
      XCTAssertEqual(PlainLanguage.recoveryHeadline, "Finish setup")
      XCTAssertEqual(PlainLanguage.recoveryShutDown, "Shut down")
      XCTAssertEqual(UpgradeSheetCopy.readySteps.count, 3)
      XCTAssertEqual(UpgradeSheetCopy.readySteps[0].title, "Shut down this Mac")
      XCTAssertEqual(UpgradeSheetCopy.readySteps[1].title, "Hold the power button")
      XCTAssertEqual(UpgradeSheetCopy.readySteps[2].title, "Finish the upgrade")
      let readyText =
        (UpgradeSheetCopy.readySteps.flatMap { [$0.title, $0.detail ?? ""] }
        + [UpgradeSheetCopy.readyChangedMindNote])
        .joined(separator: "\n")
      assertNoForbiddenJargon(readyText, context: "Ready")

      // Structured progress snapshots
      let snapshots: [FirmwareUpgradeProgressSnapshot] = [
        FirmwareUpgradeProgressSnapshot(
          isUndo: false, stepIndex: 0, totalSteps: 4, phase: "resizing"),
        FirmwareUpgradeProgressSnapshot(
          isUndo: false, stepIndex: 1, totalSteps: 4, phase: "creating"),
        FirmwareUpgradeProgressSnapshot(
          isUndo: false, stepIndex: 2, totalSteps: 4, phase: "downloading",
          bytesCompleted: 1_200_000_000, bytesTotal: 3_400_000_000),
        FirmwareUpgradeProgressSnapshot(
          isUndo: false, stepIndex: 2, totalSteps: 4, phase: "decrypting"),
        FirmwareUpgradeProgressSnapshot(
          isUndo: false, stepIndex: 2, totalSteps: 4, phase: "copying",
          bytesCompleted: 45_000_000, bytesTotal: 90_000_000),
        FirmwareUpgradeProgressSnapshot(
          isUndo: false, stepIndex: 3, totalSteps: 4, phase: "finishing"),
        FirmwareUpgradeProgressSnapshot(
          isUndo: true, stepIndex: 0, totalSteps: 1, phase: "restoring"),
        FirmwareUpgradeProgressSnapshot(
          isUndo: true, stepIndex: 0, totalSteps: 3, phase: "removing"),
        FirmwareUpgradeProgressSnapshot(
          isUndo: true, stepIndex: 1, totalSteps: 3, phase: "growing"),
        FirmwareUpgradeProgressSnapshot(
          isUndo: true, stepIndex: 2, totalSteps: 3, phase: "cleaning"),
      ]
      for snap in snapshots {
        let encoded = snap.encodedJSONString()
        XCTAssertEqual(FirmwareUpgradeProgressSnapshot.decode(encoded), snap)
        let line = UpgradeSheetCopy.plainProgressLine(for: snap)
        XCTAssertFalse(line.isEmpty)
        assertNoForbiddenJargon(line, context: "Progress(\(snap.phase))")
      }
      XCTAssertEqual(
        UpgradeSheetCopy.plainProgressLine(for: snapshots[2]),
        "Downloading 27.2 from Apple, 1.2 of 3.4 GB")

      // Restore previous startup disk has its own working & error texts, never "Removing" or "Undo".
      let restoreHeading = UpgradeSheetCopy.workingHeading(for: .restoreDefault)
      let restoreInitial = UpgradeSheetCopy.initialProgressSnapshot(for: .restoreDefault)
      let restoreLine = UpgradeSheetCopy.plainProgressLine(for: restoreInitial)
      let restoreFallback = UpgradeSheetCopy.fallbackSnapshot(
        from: "Working on startup disk", action: .restoreDefault)
      let restoreError = UpgradeSheetCopy.plainError(
        rawMessage: "Unable to restore startup disk.",
        diskChanged: false,
        canUndo: true,
        action: .restoreDefault)
      XCTAssertEqual(restoreHeading, "Restoring Startup Disk")
      XCTAssertEqual(restoreInitial.phase, "restoring")
      XCTAssertEqual(restoreLine, "Restoring your previous startup disk")
      XCTAssertEqual(restoreFallback.phase, "restoring")
      XCTAssertEqual(restoreError.headline, "Couldn’t Restore Startup Disk")
      for text in [restoreHeading, restoreLine, restoreError.headline] {
        XCTAssertFalse(text.localizedCaseInsensitiveContains("removing"), text)
        XCTAssertFalse(text.localizedCaseInsensitiveContains("undo"), text)
      }

      // Plan subtitle recognizes "is prepared for Recovery" after restoring default startup disk.
      let preparedTicket = OmarchyFirmwareUpgradeTicket(
        id: UUID(),
        action: .prepare,
        mode: .sharedESP,
        isResume: true,
        canUndo: true,
        boardTarget: "J514m",
        chip: "t6034",
        macOSVersion: "27.3.1",
        currentOmarchyFirmware: "14.8.3",
        macOSName: "Macintosh HD",
        oldStubName: "Omarchy",
        spaceRequiredBytes: 0,
        macOSBytesBefore: 537_660_000_000,
        macOSBytesAfter: 537_660_000_000,
        plannedChanges: [],
        untouchedGuarantees: [],
        handoffInstructions: [],
        summary: "“Omarchy 27.2” is prepared for Recovery."
      )
      XCTAssertEqual(
        UpgradeSheetCopy.planSubtitle(for: preparedTicket),
        "Firmware 27.2 is already prepared. Shut down your Mac to finish in Recovery.")

      // Error translations: what happened, is it safe, what to do next + Remove Omarchy warning
      let rawErrorSamples: [(String, Bool, Bool)] = [
        ("missing omarchy/upgrade-272-ready.json on the EFI partition", false, false),
        ("“Omarchy 27.2” was partly built during an earlier interrupted run", true, true),
        ("Your macOS APFS container is smaller than its partition (trapped space)", true, false),
        ("macOS refused the APFS shrink (-69606)", false, false),
        ("Not enough movable free space on macOS to carve 6.0 GB", false, false),
        ("6.0 GB of unallocated free space already sits directly after macOS", false, false),
        ("Stage 1 boot object omarchy/upgrade-272/aura-boot.macho is invalid", false, false),
        (
          "AppleStubBuilder failed while personalizing stub with Mach-O boot.bin and policy", true,
          true
        ),
        ("Omarchy 27.2 is the only Omarchy startup area left", false, false),
      ]
      for (raw, diskChanged, canUndo) in rawErrorSamples {
        let err = UpgradeSheetCopy.plainError(
          rawMessage: raw, diskChanged: diskChanged, canUndo: canUndo, action: .prepare)
        let full = "\(err.headline)\n\(err.whatHappened)\n\(err.safety)\n\(err.nextStep)"
        assertNoForbiddenJargon(full, context: "Error(\(raw))")
        if full.contains("Remove Omarchy") {
          XCTAssertTrue(
            full.contains("deletes all of Omarchy") || full.contains("delete all of Omarchy"),
            "Mention of Remove Omarchy must warn it deletes all of Omarchy: \(full)")
        }
      }
    }

    func testProgressBarIsMonotonicNeverReaches100AndShowsTimeLeftOnlyFromMeasuredSpeed() {
      let t0 = Date(timeIntervalSinceReferenceDate: 1_000)
      var tracker = UpgradeProgressTracker(
        initial: FirmwareUpgradeProgressSnapshot(
          isUndo: false, stepIndex: 0, totalSteps: 4, phase: "resizing"),
        startedAt: t0)
      XCTAssertEqual(tracker.displayedFraction, 0.0)
      // Unmeasurable step: NO time left, shows elapsed time only!
      XCTAssertNil(tracker.measuredRemainingText(at: t0.addingTimeInterval(25)))
      XCTAssertTrue(tracker.secondaryStatusText(at: t0.addingTimeInterval(25)).contains("elapsed"))

      // Step 1: creating (step 0 finished)
      tracker.update(
        with: FirmwareUpgradeProgressSnapshot(
          isUndo: false, stepIndex: 1, totalSteps: 4, phase: "creating"),
        at: t0.addingTimeInterval(30))
      XCTAssertEqual(tracker.displayedFraction, 0.10, accuracy: 0.001)
      XCTAssertNil(tracker.measuredRemainingText(at: t0.addingTimeInterval(35)))

      // Step 2: real byte download starts at 0 / 3.4 GB
      let dlStart = t0.addingTimeInterval(40)
      tracker.update(
        with: FirmwareUpgradeProgressSnapshot(
          isUndo: false, stepIndex: 2, totalSteps: 4, phase: "downloading",
          bytesCompleted: 0, bytesTotal: 3_400_000_000),
        at: dlStart)
      // Too early (< 3s): no time left yet
      tracker.update(
        with: FirmwareUpgradeProgressSnapshot(
          isUndo: false, stepIndex: 2, totalSteps: 4, phase: "downloading",
          bytesCompleted: 100_000_000, bytesTotal: 3_400_000_000),
        at: dlStart.addingTimeInterval(1.5))
      XCTAssertNil(tracker.measuredRemainingText(at: dlStart.addingTimeInterval(1.5)))

      // After 36s with 1.2 GB of 3.4 GB -> real measured speed -> shows time left!
      let dlMid = dlStart.addingTimeInterval(36)
      tracker.update(
        with: FirmwareUpgradeProgressSnapshot(
          isUndo: false, stepIndex: 2, totalSteps: 4, phase: "downloading",
          bytesCompleted: 1_200_000_000, bytesTotal: 3_400_000_000),
        at: dlMid)
      let afterMid = tracker.displayedFraction
      XCTAssertGreaterThan(afterMid, 0.30)
      XCTAssertLessThan(afterMid, 0.50)
      let eta = tracker.measuredRemainingText(at: dlMid)
      XCTAssertEqual(eta, "About 2 min remaining")

      // Regression / second smaller member MUST NOT move bar backward!
      tracker.update(
        with: FirmwareUpgradeProgressSnapshot(
          isUndo: false, stepIndex: 2, totalSteps: 4, phase: "downloading",
          bytesCompleted: 0, bytesTotal: 50_000_000),
        at: dlMid.addingTimeInterval(5))
      XCTAssertEqual(tracker.displayedFraction, afterMid)

      // Unmeasurable decrypting step holds bar steady and switches back to elapsed time (NO ETA)!
      let decStart = dlMid.addingTimeInterval(10)
      tracker.update(
        with: FirmwareUpgradeProgressSnapshot(
          isUndo: false, stepIndex: 2, totalSteps: 4, phase: "decrypting"),
        at: decStart)
      XCTAssertEqual(tracker.displayedFraction, afterMid)
      XCTAssertNil(tracker.measuredRemainingText(at: decStart.addingTimeInterval(45)))
      XCTAssertTrue(
        tracker.secondaryStatusText(at: decStart.addingTimeInterval(45)).contains("elapsed"))

      // Final in-flight step never reaches 100% before completion.
      tracker.update(
        with: FirmwareUpgradeProgressSnapshot(
          isUndo: false, stepIndex: 3, totalSteps: 4, phase: "finishing"),
        at: decStart.addingTimeInterval(60))
      XCTAssertGreaterThan(tracker.displayedFraction, afterMid)
      XCTAssertLessThan(tracker.displayedFraction, 1.0)
    }

    func testProbeDisplayUsesPassiveStatusWithoutWakingLiveHelper() async {
      final class CallCounter: @unchecked Sendable {
        var count = 0
      }

      // Stopped mismatched helper reports .outdated passively without waking XPC.
      let outdatedCalls = CallCounter()
      let outdated = await InstallerHelperSetup.probeDisplay(
        passiveStatus: { .outdated },
        liveProbe: {
          outdatedCalls.count += 1
          return .current
        },
        canInstall: true
      )
      XCTAssertEqual(outdated, HelperDisplay(status: .outdated, canInstall: true))
      XCTAssertEqual(outdatedCalls.count, 0)

      // Active or unverifiable helper reports .busy passively without waking XPC.
      let busyCalls = CallCounter()
      let busy = await InstallerHelperSetup.probeDisplay(
        passiveStatus: { .busy },
        liveProbe: {
          busyCalls.count += 1
          return .current
        },
        canInstall: true
      )
      XCTAssertEqual(busy, HelperDisplay(status: .busy, canInstall: true))
      XCTAssertEqual(busyCalls.count, 0)

      // Matching or unloaded helper falls through to liveProbe (preserving .disabled/.current).
      let liveCalls = CallCounter()
      let disabled = await InstallerHelperSetup.probeDisplay(
        passiveStatus: { nil },
        liveProbe: {
          liveCalls.count += 1
          return .disabled
        },
        canInstall: true
      )
      XCTAssertEqual(disabled, HelperDisplay(status: .disabled, canInstall: true))
      XCTAssertEqual(liveCalls.count, 1)
    }

    #if DEBUG
      @MainActor
      func testEveryUpgradeSheetStateFitsWithoutScrollingAndRendersValidPNGs() throws {
        let outDir = FileManager.default.temporaryDirectory
          .appendingPathComponent("upgrade-sheet-shots-\(UUID().uuidString)", isDirectory: true)
          .path
        defer { try? FileManager.default.removeItem(atPath: outDir) }

        let sizes = try UpgradeSheetShotRenderer.renderAll(to: outDir)
        XCTAssertEqual(sizes.count, UpgradeSheetPreviewState.allCases.count)

        for state in UpgradeSheetPreviewState.allCases {
          let size = try XCTUnwrap(sizes[state.rawValue], "Missing size for \(state.rawValue)")
          let expectedWidth: CGFloat = state == .ready ? 760 : 460
          XCTAssertEqual(size.width, expectedWidth, accuracy: 2, "\(state.rawValue) width")
          // Every state must fit comfortably on a 13"/14" MacBook screen without scrolling.
          let heightLimit: CGFloat =
            state == .ready ? 500 : (state == .planDetails ? 520 : 480)
          XCTAssertGreaterThan(size.height, 140, "\(state.rawValue) too short")
          XCTAssertLessThanOrEqual(
            size.height, heightLimit,
            "\(state.rawValue) height \(size.height) exceeds \(heightLimit)")

          let pngURL = URL(fileURLWithPath: outDir).appendingPathComponent("\(state.rawValue).png")
          let pngData = try Data(contentsOf: pngURL)
          XCTAssertGreaterThan(pngData.count, 1000, "\(state.rawValue) PNG too small")
          // Verify valid PNG magic header
          XCTAssertEqual(
            Array(pngData.prefix(8)), [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
        }
      }
    #endif
  }
#endif
