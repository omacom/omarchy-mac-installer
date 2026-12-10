#if os(macOS)
  import Foundation
  import OmarchyAppleInstallerTrustCore
  import OmarchyMacOSVM
  import Testing

  @testable import OmarchyInstallerUXCore

  struct UnifiedInstallProgressTests {
    @Test func monotonicAcrossSlowBackgroundDownloadAndEveryVMStage() {
      var snapshots: [UnifiedInstallProgress] = []

      snapshots.append(
        UnifiedInstallProgress(
          phase: .installingOmarchy,
          omarchyFraction: 0.0,
          macOSVMDownload: .notStarted))
      snapshots.append(
        UnifiedInstallProgress(
          phase: .installingOmarchy,
          omarchyFraction: 0.1,
          macOSVMDownload: .waitingForResize))
      snapshots.append(
        UnifiedInstallProgress(
          phase: .installingOmarchy,
          omarchyFraction: 0.2,
          macOSVMDownload: .running(MacOSVMProgress(stage: .downloading, fraction: 0.0))))
      snapshots.append(
        UnifiedInstallProgress(
          phase: .installingOmarchy,
          omarchyFraction: 0.5,
          macOSVMDownload: .running(MacOSVMProgress(stage: .downloading, fraction: 0.25))))
      snapshots.append(
        UnifiedInstallProgress(
          phase: .installingOmarchy,
          omarchyFraction: 0.95,
          macOSVMDownload: .running(MacOSVMProgress(stage: .downloading, fraction: 0.5))))

      snapshots.append(
        UnifiedInstallProgress(
          phase: .preparingMacOSVM,
          omarchyFraction: 0.95,
          macOSVMDownload: .running(MacOSVMProgress(stage: .downloading, fraction: 0.5)),
          macOSVMStep: .running(MacOSVMProgress(stage: .preparingDisk, fraction: 0.0))))
      snapshots.append(
        UnifiedInstallProgress(
          phase: .preparingMacOSVM,
          omarchyFraction: 1.0,
          macOSVMDownload: .running(MacOSVMProgress(stage: .downloading, fraction: 0.6)),
          macOSVMStep: .running(MacOSVMProgress(stage: .preparingDisk, fraction: 1.0))))

      let remainingStages: [(MacOSVMProgress.Stage, [Double])] = [
        (.downloading, [0.6, 0.8, 1.0]),
        (.verifying, [0.0, 0.5, 1.0]),
        (.restoring, [0.0, 0.5, 1.0]),
        (.finishing, [0.0, 0.5, 1.0]),
        (.packing, [0.0, 0.5, 1.0]),
        (.checksumming, [0.0, 0.5, 1.0]),
        (.cleaningUp, [0.0, 0.5, 1.0]),
      ]
      for (stage, fractions) in remainingStages {
        for fraction in fractions {
          let downloadState: MacOSVMDownloadState =
            stage == .downloading || stage == .verifying
            ? .running(MacOSVMProgress(stage: stage, fraction: fraction))
            : .finished
          snapshots.append(
            UnifiedInstallProgress(
              phase: .preparingMacOSVM,
              omarchyFraction: 1.0,
              macOSVMDownload: downloadState,
              macOSVMStep: .running(MacOSVMProgress(stage: stage, fraction: fraction))))
        }
      }
      snapshots.append(
        UnifiedInstallProgress(
          phase: .preparingMacOSVM,
          omarchyFraction: 1.0,
          macOSVMDownload: .finished,
          macOSVMStep: .running(MacOSVMProgress(stage: .done))))
      snapshots.append(
        UnifiedInstallProgress(
          phase: .preparingMacOSVM,
          omarchyFraction: 1.0,
          macOSVMDownload: .finished,
          macOSVMStep: .finished))

      assertMonotonicAndBounded(snapshots)
      #expect(snapshots.first?.overallFraction == 0.0)
      #expect(snapshots.last?.overallFraction == 1.0)
    }

    @Test func monotonicWhenDownloadFinishesDuringStep1() {
      var snapshots: [UnifiedInstallProgress] = []

      snapshots.append(
        UnifiedInstallProgress(
          phase: .installingOmarchy,
          omarchyFraction: 0.0,
          macOSVMDownload: .running(MacOSVMProgress(stage: .downloading, fraction: 0.0))))
      snapshots.append(
        UnifiedInstallProgress(
          phase: .installingOmarchy,
          omarchyFraction: 0.4,
          macOSVMDownload: .running(MacOSVMProgress(stage: .downloading, fraction: 0.5))))
      snapshots.append(
        UnifiedInstallProgress(
          phase: .installingOmarchy,
          omarchyFraction: 0.7,
          macOSVMDownload: .running(MacOSVMProgress(stage: .downloading, fraction: 1.0))))
      snapshots.append(
        UnifiedInstallProgress(
          phase: .installingOmarchy,
          omarchyFraction: 0.85,
          macOSVMDownload: .running(MacOSVMProgress(stage: .verifying, fraction: 0.5))))
      snapshots.append(
        UnifiedInstallProgress(
          phase: .installingOmarchy,
          omarchyFraction: 0.95,
          macOSVMDownload: .finished))

      let endOfStep1 = snapshots.last!.overallFraction
      #expect(abs(endOfStep1 - (0.25 * 0.95 + 0.75 * 0.39)) < 1e-9)

      let allStages: [MacOSVMProgress.Stage] = [
        .preparingDisk, .downloading, .verifying, .restoring, .finishing,
        .packing, .checksumming, .cleaningUp,
      ]
      for stage in allStages {
        for fraction in [0.0, 0.5, 1.0] {
          snapshots.append(
            UnifiedInstallProgress(
              phase: .preparingMacOSVM,
              omarchyFraction: 1.0,
              macOSVMDownload: .finished,
              macOSVMStep: .running(MacOSVMProgress(stage: stage, fraction: fraction))))
        }
      }
      snapshots.append(
        UnifiedInstallProgress(
          phase: .preparingMacOSVM,
          omarchyFraction: 1.0,
          macOSVMDownload: .finished,
          macOSVMStep: .running(MacOSVMProgress(stage: .done))))
      snapshots.append(
        UnifiedInstallProgress(
          phase: .preparingMacOSVM,
          omarchyFraction: 1.0,
          macOSVMDownload: .finished,
          macOSVMStep: .finished))

      assertMonotonicAndBounded(snapshots)
      let entryOfStep2 = snapshots[5].overallFraction
      #expect(abs(entryOfStep2 - (0.25 + 0.75 * 0.39)) < 1e-9)
      #expect(entryOfStep2 > endOfStep1)
      #expect(snapshots.last?.overallFraction == 1.0)
    }

    @Test func monotonicWhenTransferAlreadyStaged() {
      var snapshots: [UnifiedInstallProgress] = []
      for fraction in [0.0, 0.25, 0.5, 0.95] {
        snapshots.append(
          UnifiedInstallProgress(
            phase: .installingOmarchy,
            omarchyFraction: fraction,
            macOSVMDownload: .notStarted,
            transferAlreadyStaged: true))
      }
      #expect(abs(snapshots.last!.overallFraction - (0.95 * 0.95)) < 1e-9)

      snapshots.append(
        UnifiedInstallProgress(
          phase: .preparingMacOSVM,
          omarchyFraction: 1.0,
          macOSVMStep: .running(MacOSVMProgress(stage: .preparingDisk, fraction: 0.0)),
          transferAlreadyStaged: true))
      #expect(abs(snapshots.last!.overallFraction - 0.95) < 1e-9)

      snapshots.append(
        UnifiedInstallProgress(
          phase: .preparingMacOSVM,
          omarchyFraction: 1.0,
          macOSVMStep: .running(MacOSVMProgress(stage: .done)),
          transferAlreadyStaged: true))
      snapshots.append(
        UnifiedInstallProgress(
          phase: .preparingMacOSVM,
          omarchyFraction: 1.0,
          macOSVMStep: .finished,
          transferAlreadyStaged: true))

      assertMonotonicAndBounded(snapshots)
      #expect(snapshots.first?.overallFraction == 0.0)
      #expect(snapshots.last?.overallFraction == 1.0)
    }

    @Test func clampsOutOfRangeInputsAndRespectsMinimumFraction() {
      let belowZero = UnifiedInstallProgress(
        phase: .installingOmarchy,
        omarchyFraction: -0.5,
        minimumFraction: -0.2)
      #expect(belowZero.overallFraction == 0.0)

      let aboveOne = UnifiedInstallProgress(
        phase: .preparingMacOSVM,
        omarchyFraction: 2.0,
        macOSVMStep: .finished,
        minimumFraction: 1.5)
      #expect(aboveOne.overallFraction == 1.0)

      let guarded = UnifiedInstallProgress(
        phase: .preparingMacOSVM,
        omarchyFraction: 1.0,
        macOSVMDownload: .finished,
        macOSVMStep: .running(MacOSVMProgress(stage: .preparingDisk)),
        minimumFraction: 0.55)
      #expect(guarded.overallFraction == 0.55)
    }

    @Test func singleStatusLineTracksCurrentActivityAcrossBothPhasesAndFailures() {
      let preparingDisk = UnifiedInstallProgress(
        phase: .installingOmarchy,
        omarchyFraction: 0.2,
        omarchyPhaseTitle: "Preparing disk space…",
        macOSVMDownload: .waitingForResize)
      #expect(preparingDisk.headline == PlainLanguage.installUnifiedHeadline)
      #expect(preparingDisk.showsProgressBar)
      #expect(!preparingDisk.isFailed)
      #expect(preparingDisk.statusLine == "Preparing disk space…")
      #expect(preparingDisk.failureDetail == nil)

      let installingWithDownload = UnifiedInstallProgress(
        phase: .installingOmarchy,
        omarchyFraction: 0.5,
        omarchyPhaseTitle: "Installing Omarchy…",
        macOSVMDownload: .running(
          MacOSVMProgress(stage: .downloading, fraction: 0.25, detail: "4 of 18 GB")))
      #expect(
        installingWithDownload.statusLine == "Installing Omarchy… (downloading macOS 4 of 18 GB)")

      let installingVerifying = UnifiedInstallProgress(
        phase: .installingOmarchy,
        omarchyFraction: 0.8,
        omarchyPhaseTitle: "Installing Omarchy…",
        macOSVMDownload: .running(MacOSVMProgress(stage: .verifying, fraction: 0.5)))
      #expect(
        installingVerifying.statusLine == "Installing Omarchy… (verifying macOS download)")

      let vmDownloading = UnifiedInstallProgress(
        phase: .preparingMacOSVM,
        omarchyFraction: 1.0,
        macOSVMDownload: .running(
          MacOSVMProgress(stage: .downloading, fraction: 0.66, detail: "12 of 18 GB")),
        macOSVMStep: .running(
          MacOSVMProgress(stage: .downloading, fraction: 0.66, detail: "12 of 18 GB")))
      #expect(vmDownloading.headline == PlainLanguage.installUnifiedHeadline)
      #expect(vmDownloading.showsProgressBar)
      #expect(vmDownloading.statusLine == "Downloading macOS: 12 of 18 GB")

      let vmRestoring = UnifiedInstallProgress(
        phase: .preparingMacOSVM,
        omarchyFraction: 1.0,
        macOSVMDownload: .finished,
        macOSVMStep: .running(MacOSVMProgress(stage: .restoring, fraction: 0.5)))
      #expect(vmRestoring.statusLine == "Restoring the macOS VM…")

      let vmPacking = UnifiedInstallProgress(
        phase: .preparingMacOSVM,
        omarchyFraction: 1.0,
        macOSVMDownload: .finished,
        macOSVMStep: .running(
          MacOSVMProgress(stage: .packing, fraction: 0.7, detail: "13 GB written")))
      #expect(vmPacking.statusLine == "Packing onto VMXFER: 13 GB written")

      let vmFailed = UnifiedInstallProgress(
        phase: .preparingMacOSVM,
        omarchyFraction: 1.0,
        macOSVMDownload: .finished,
        macOSVMStep: .failed("Restore timed out"))
      #expect(!vmFailed.showsProgressBar)
      #expect(vmFailed.isFailed)
      #expect(vmFailed.headline == MacOSVMStepState.failed("Restore timed out").headline)
      #expect(vmFailed.statusLine == nil)
      #expect(vmFailed.failureDetail?.contains("Restore timed out") == true)
    }

    @Test func guestVMAccountSummaryDistinguishesDefaultAndCustomPassword() {
      let defaultSummary = PlainLanguage.macOSVMAccountSummary(
        username: MacOSVMAccount.defaultUsername, password: MacOSVMAccount.defaultPassword)
      #expect(
        defaultSummary == "Guest VM login (used inside Linux later): omarchy · password “omarchy”")

      let customSummary = PlainLanguage.macOSVMAccountSummary(
        username: "vmuser", password: "my-secret-password")
      #expect(customSummary.contains("vmuser"))
      #expect(customSummary.contains("custom password"))
      #expect(!customSummary.contains("my-secret-password"))

      #expect(PlainLanguage.macOSVMUsernameLabel == "Guest VM username")
      #expect(PlainLanguage.macOSVMPasswordLabel == "Guest VM password")
      #expect(PlainLanguage.macOSVMAccountNote.contains("not your Mac password"))
    }

    private func assertMonotonicAndBounded(_ snapshots: [UnifiedInstallProgress]) {
      #expect(!snapshots.isEmpty)
      for index in snapshots.indices {
        let fraction = snapshots[index].overallFraction
        #expect(fraction >= 0.0)
        #expect(fraction <= 1.0)
        if index > 0 {
          #expect(fraction >= snapshots[index - 1].overallFraction)
        }
      }
    }
  }
#endif
