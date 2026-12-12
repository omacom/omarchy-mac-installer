#if os(macOS)
  import Foundation
  import OmarchyMacOSVM

  public enum MacOSVMStepState: Equatable, Sendable {
    case notRequested
    case running(MacOSVMProgress)
    case finished
    case failed(String)
    case skipped

    public var headline: String {
      switch self {
      case .notRequested: ""
      case .running: "Preparing the macOS VM"
      case .finished: "The macOS VM is ready"
      case .failed: "The macOS VM wasn’t set up"
      case .skipped: "The macOS VM was skipped"
      }
    }

    public var detail: String {
      switch self {
      case .notRequested: ""
      case .running(let progress):
        [progress.title, progress.detail].compactMap { $0 }.joined(separator: ": ")
          + "."
      case .finished:
        "It’s on the VMXFER partition. After Omarchy’s first start and one restart, the “macOS” app opens it."
      case .failed(let message):
        Self.sentence(message)
          + " Retry continues from what is already downloaded, or skip it: Omarchy installs as usual and `omarchy-macos-vm install` there shows the manual macOS step."
      case .skipped:
        "Omarchy installs as usual. Later, `omarchy-macos-vm install` in Omarchy shows the manual macOS step."
      }
    }

    static func sentence(_ message: String) -> String {
      let trimmed = message.trimmingCharacters(in: .whitespacesAndNewlines)
      guard let last = trimmed.last else { return "" }
      return ".!?…".contains(last) ? trimmed : trimmed + "."
    }

    public var overallFraction: Double? {
      if case .running(let progress) = self { return progress.overallFraction }
      return nil
    }

    public var stepFractions: [Double]? {
      if case .running(let progress) = self { return progress.stepFractions }
      return nil
    }
  }

  public enum MacOSVMDownloadState: Equatable, Sendable {
    case notStarted
    case waitingForResize
    case running(MacOSVMProgress)
    case finished
    case failed(String)
    case stopped
  }

  public struct UnifiedInstallProgress: Equatable, Sendable {
    public enum Phase: Equatable, Sendable {
      case installingOmarchy
      case preparingMacOSVM
    }

    public static let standardOmarchyWeight = 0.25
    public static let standardMacOSVMWeight = 0.75
    public static let stagedOmarchyWeight = 0.95
    public static let stagedMacOSVMWeight = 0.05

    public static let downloadStageWeight = 0.35
    public static let verifyStageWeight = 0.04
    public static var downloadTotalWeight: Double { downloadStageWeight + verifyStageWeight }

    public let phase: Phase
    public let headline: String
    public let overallFraction: Double
    public let showsProgressBar: Bool
    public let isFailed: Bool
    public let statusLine: String?
    public let failureDetail: String?

    public init(
      phase: Phase,
      omarchyFraction: Double,
      omarchyPhaseTitle: String? = nil,
      macOSVMDownload: MacOSVMDownloadState = .notStarted,
      macOSVMStep: MacOSVMStepState = .notRequested,
      transferAlreadyStaged: Bool = false,
      minimumFraction: Double = 0
    ) {
      self.phase = phase
      let omarchyWeight =
        transferAlreadyStaged ? Self.stagedOmarchyWeight : Self.standardOmarchyWeight
      let vmWeight =
        transferAlreadyStaged ? Self.stagedMacOSVMWeight : Self.standardMacOSVMWeight

      let downloadFraction = Self.downloadContribution(
        for: macOSVMDownload, transferAlreadyStaged: transferAlreadyStaged)
      let vmStepFraction: Double =
        switch macOSVMStep {
        case .notRequested: 0
        case .running(let progress): Self.clamp01(progress.overallFraction)
        case .finished, .skipped: 1
        case .failed: 0
        }

      let rawFraction: Double =
        switch phase {
        case .installingOmarchy:
          omarchyWeight * Self.clamp01(omarchyFraction) + vmWeight * downloadFraction
        case .preparingMacOSVM:
          omarchyWeight + vmWeight * max(downloadFraction, vmStepFraction)
        }
      self.overallFraction = Self.clamp01(max(Self.clamp01(minimumFraction), rawFraction))

      let failed: Bool
      if case .failed = macOSVMStep, phase == .preparingMacOSVM {
        failed = true
      } else {
        failed = false
      }
      self.isFailed = failed
      self.showsProgressBar = !failed
      self.headline = failed ? macOSVMStep.headline : PlainLanguage.installUnifiedHeadline

      if failed {
        self.statusLine = nil
        let stepDetail = macOSVMStep.detail
        self.failureDetail = stepDetail.isEmpty ? nil : stepDetail
      } else {
        self.failureDetail = nil
        self.statusLine = Self.buildStatusLine(
          phase: phase,
          omarchyPhaseTitle: omarchyPhaseTitle,
          macOSVMDownload: macOSVMDownload,
          macOSVMStep: macOSVMStep
        )
      }
    }

    public static func downloadContribution(
      for download: MacOSVMDownloadState,
      transferAlreadyStaged: Bool = false
    ) -> Double {
      guard !transferAlreadyStaged else { return 0 }
      switch download {
      case .notStarted, .waitingForResize, .failed, .stopped:
        return 0
      case .running(let progress):
        switch progress.stage {
        case .preparingDisk:
          return 0
        case .downloading:
          return downloadStageWeight * clamp01(progress.fraction ?? 0)
        case .verifying:
          return downloadStageWeight + verifyStageWeight * clamp01(progress.fraction ?? 0)
        case .restoring, .finishing, .packing, .checksumming, .cleaningUp, .done:
          return downloadTotalWeight
        }
      case .finished:
        return downloadTotalWeight
      }
    }

    private static func buildStatusLine(
      phase: Phase,
      omarchyPhaseTitle: String?,
      macOSVMDownload: MacOSVMDownloadState,
      macOSVMStep: MacOSVMStepState
    ) -> String? {
      switch phase {
      case .installingOmarchy:
        let trimmedTitle = omarchyPhaseTitle?.trimmingCharacters(in: .whitespacesAndNewlines)
        let base =
          (trimmedTitle?.isEmpty == false)
          ? trimmedTitle! : PlainLanguage.installPhaseTitle(forPhase: "omarchy_install")
        guard case .running(let progress) = macOSVMDownload else { return base }
        switch progress.stage {
        case .downloading:
          let trimmedDetail = progress.detail?.trimmingCharacters(in: .whitespacesAndNewlines)
          if let detail = trimmedDetail, !detail.isEmpty {
            return "\(base) (downloading macOS \(detail))"
          }
          return "\(base) (downloading macOS)"
        case .verifying:
          return "\(base) (verifying macOS download)"
        default:
          return base
        }
      case .preparingMacOSVM:
        switch macOSVMStep {
        case .running(let progress):
          return PlainLanguage.macOSVMStageStatus(for: progress)
        case .finished:
          return PlainLanguage.macOSVMStageStatus(for: MacOSVMProgress(stage: .done))
        case .failed, .notRequested, .skipped:
          return nil
        }
      }
    }

    private static func clamp01(_ value: Double) -> Double {
      min(1, max(0, value))
    }
  }
#endif
