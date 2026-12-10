#if DEBUG && os(macOS)
  import Foundation
  import OmarchyAppleInstallerTrustCore
  import OmarchyMacOSVM
  import XCTest
  @testable import OmarchyInstallerUXCore

  @MainActor
  final class InstallerSimulationTests: XCTestCase {
    func testReserveColorPreviewCrossesBoundaryAndClearsAgain() async {
      let session = InstallerSession(
        environment: InstallerSimulationEnvironment(scenario: .reserveColorPreview, delay: .zero))
      await session.inspect()
      await session.continueToPlan()
      session.continueToPlanReview()
      for size: UInt64 in [42_000_000_000, 43_000_000_000, 42_000_000_000] {
        await session.replan(omarchyBytes: size)
        guard case .planReview(let plan, _) = session.phase else {
          return XCTFail("Expected disk review")
        }
        XCTAssertEqual(plan.omarchyBytes, size)
        XCTAssertEqual(plan.macOSSpaceCaution(for: size) != nil, size > 42_000_000_000)
      }
    }

    func testMacOSAlreadyBelowItsReserveIsRefusedWithTheDeficit() async {
      // As in the planner: no space can be taken from macOS, so the shortfall
      // is Omarchy's 40 GB minimum plus the 3 GB below the 38 GB reserve.
      let session = InstallerSession(
        environment: InstallerSimulationEnvironment(scenario: .lowReserve, delay: .zero))
      await session.inspect()
      await session.continueToPlan()
      guard case .failed(let failure) = session.phase else {
        return XCTFail("Expected a refusal")
      }
      XCTAssertEqual(failure.headline, "Free up at least 43 GB to install Omarchy")
      XCTAssertFalse(session.hasExecutionStarted)
    }

    func testTightDiskSimulationKeepsHardMacOSReserve() async {
      let session = InstallerSession(
        environment: InstallerSimulationEnvironment(scenario: .tightDisk, delay: .zero))
      await session.inspect()
      await session.continueToPlan()
      session.continueToPlanReview()
      await session.replan(omarchyBytes: 55_000_000_000)
      guard case .planReview(let plan, _) = session.phase else {
        return XCTFail("Expected disk review")
      }
      XCTAssertEqual(plan.maximumBytes, 42_000_000_000)
      XCTAssertEqual(plan.omarchyBytes, plan.maximumBytes)
      XCTAssertEqual(plan.macOSFreeBeforeAllocationBytes! - plan.omarchyBytes, 38_000_000_000)
    }

    func testGenericAndQuantifiedPlanningFailuresRemainDistinct() async {
      for (scenario, headline) in [
        (InstallerSimulationScenario.planFailure, "There isn’t enough usable disk space"),
        (.insufficientSpace, "Free up at least 6 GB to install Omarchy"),
      ] {
        let session = InstallerSession(
          environment: InstallerSimulationEnvironment(scenario: scenario, delay: .zero))
        await session.inspect()
        await session.continueToPlan()
        guard case .failed(let failure) = session.phase else { return XCTFail(scenario.title) }
        XCTAssertEqual(failure.headline, headline)
        XCTAssertFalse(session.hasExecutionStarted)
      }
    }

    func testDiskAlignmentDoesNotClaimSelected180GBIsACapacityLimit() async throws {
      let environment = InstallerSimulationEnvironment(scenario: .allocationAligned, delay: .zero)
      let session = InstallerSession(environment: environment)
      await session.inspect()
      await session.continueToPlan()
      session.continueToPlanReview()
      session.setAcknowledged(true)
      await session.replan(omarchyBytes: 180_000_000_000)
      guard case .planReview(let plan, let acknowledged) = session.phase else {
        return XCTFail("Expected disk review")
      }
      XCTAssertNotEqual(plan.omarchyBytes, 180_000_000_000)
      XCTAssertEqual(DiskSizeInput().display(plan.omarchyBytes), "180")
      XCTAssertNil(session.allocationNotice)
      XCTAssertFalse(acknowledged)
    }

    func testTheThreeChannelStatesPreviewDistinctly() async throws {
      let expected: [(InstallerSimulationScenario, ReleaseChannelAvailability, String, String)] = [
        (
          .noMacRelease, .noRelease, "Edge — No Mac release yet",
          "No Mac release on this channel yet"
        ),
        (
          .modelNotOnChannel,
          .modelUnavailable(
            supportedDeviceIdentifiers: InstallerSimulationEnvironment.simulatedCatalogDevices),
          "Edge — Not available for this Mac", PlainLanguage.blockedHeadline
        ),
        (
          .channelUnreachable, .checkFailed(.network), "Edge — Couldn’t load",
          "This channel’s release list wasn’t found"
        ),
      ]
      for (scenario, availability, menuItem, headline) in expected {
        let session = InstallerSession(
          environment: InstallerSimulationEnvironment(scenario: scenario, delay: .zero))
        await session.inspect()
        await session.refreshChannelAvailability()
        XCTAssertEqual(session.channelAvailability[.edge], availability, scenario.title)
        XCTAssertEqual(session.channelAvailability[.stable], .noRelease, scenario.title)
        let item = PlainLanguage.channelMenuItem(.edge, availability: availability)
        XCTAssertEqual(item, menuItem, scenario.title)
        await session.continueToPlan()
        guard case .failed(let failure) = session.phase else {
          return XCTFail(scenario.title)
        }
        XCTAssertEqual(failure.headline, headline, scenario.title)
      }
    }

    func testSyntheticJournalPassesRealDecoder() throws {
      let data = InstallerSimulationEnvironment.journalLines.reduce(into: Data()) { $0.append($1) }
      let transcript = try AppleInstallerTrustCore().validateEngineTranscript(data)
      XCTAssertEqual(transcript.checkpoints.count, 3)
      XCTAssertEqual(transcript.completion, .awaitingRecovery)
    }

    func testEveryScenarioReachesItsExpectedOutcome() async throws {
      for scenario in InstallerSimulationScenario.allCases {
        let environment = InstallerSimulationEnvironment(scenario: scenario, delay: .zero)
        XCTAssertTrue(environment.isSimulation)
        let session = InstallerSession(environment: environment)
        await session.inspect()
        switch scenario {
        case .unsupported, .engineUnavailable:
          guard case .unsupported(let failure) = session.phase else {
            return XCTFail(scenario.title)
          }
          if scenario == .unsupported {
            XCTAssertTrue(failure.isBlockedModel)
            XCTAssertTrue(
              failure.plainDetail.contains(
                "MacBook Pro 14-inch (M4 Pro, 2024) · Mac16,8 · apple,j614s"))
            let remedy = try XCTUnwrap(failure.remedy)
            XCTAssertTrue(remedy.contains("(35 models)"), remedy)
            XCTAssertTrue(remedy.contains("M3: iMac, MacBook Air, MacBook Pro"), remedy)
            XCTAssertTrue(remedy.contains("A18 Pro: MacBook Neo"), remedy)
          }
          XCTAssertFalse(session.canStartInstallation)
          continue
        case .existingInstall, .skippedRecoveryAccount, .startedRecoveryAccount:
          guard case .existingInstallRefused = session.phase else { return XCTFail(scenario.title) }
          XCTAssertEqual(session.canSetUpRecoveryAccount, scenario != .existingInstall)
          XCTAssertEqual(session.recoveryAccountStarted, scenario == .startedRecoveryAccount)
          if scenario != .existingInstall {
            session.setUpRecoveryAccount()
            XCTAssertTrue(session.shutDown())
            XCTAssertTrue(
              try XCTUnwrap(session.shutdownMessage).contains("Simulation complete"),
              scenario.title)
          }
          continue
        default: break
        }
        await session.continueToPlan()
        switch scenario {
        case .downloadFailure, .invalidDownload, .outdatedInstaller, .planFailure,
          .insufficientSpace, .lowReserve,
          .noMacRelease, .modelNotOnChannel, .channelUnreachable:
          guard case .failed = session.phase else { return XCTFail(scenario.title) }
          XCTAssertFalse(session.hasExecutionStarted)
          XCTAssertTrue(session.canInspect)
          continue
        default: break
        }
        session.continueToPlanReview()
        if scenario == .allocationClamped {
          session.setAcknowledged(true)
          await session.replan(omarchyBytes: 650_000_000_000)
          guard case .planReview(let plan, let acknowledged) = session.phase else {
            return XCTFail(scenario.title)
          }
          XCTAssertEqual(plan.omarchyBytes, 137_438_953_472)
          XCTAssertEqual(plan.maximumBytes, plan.omarchyBytes)
          XCTAssertFalse(acknowledged)
          XCTAssertEqual(session.planRevision, 2)
          XCTAssertNotNil(session.allocationNotice)
        }
        session.setAcknowledged(true)
        session.approve()
        if scenario == .approvalChanged {
          guard case .failed = session.phase else { return XCTFail(scenario.title) }
          XCTAssertFalse(environment.hasApprovedPlan)
          continue
        }
        if scenario == .missingHelper {
          XCTAssertFalse(session.canStartInstallation)
          XCTAssertTrue(session.canEditPlan)
          continue
        }
        session.presentInstallCredentials()
        let dummy = try MachineOwnerAuthorization(
          username: "simulation", password: Data("simulation-only".utf8))
        await session.submit(dummy)
        if scenario == .credentialsRejected {
          XCTAssertEqual(session.credentialSheet.context?.error, .credentialsRejected)
          XCTAssertFalse(session.hasExecutionStarted)
          await session.submit(dummy)
        }
        if scenario == .spaceChanged {
          guard case .failed(let failure) = session.phase else { return XCTFail(scenario.title) }
          XCTAssertTrue(failure.replanAvailable)
          XCTAssertTrue(failure.plainDetail.contains("No disk changes were made."))
          XCTAssertFalse(session.hasExecutionStarted)
          XCTAssertTrue(session.canInspect)
          await session.replanAfterEngineRefusal()
          guard case .planReview(let plan, let acknowledged) = session.phase else {
            return XCTFail(scenario.title)
          }
          XCTAssertEqual(plan.omarchyBytes, 133_000_000_000)
          XCTAssertFalse(acknowledged)
          XCTAssertFalse(environment.hasApprovedPlan)
          XCTAssertEqual(
            session.allocationNotice,
            "Space for Omarchy changed from 137 GB to 133 GB. Review the updated size before installing."
          )
          session.setAcknowledged(true)
          session.approve()
          session.presentInstallCredentials()
          await session.submit(dummy)
        }
        if scenario == .recoveryRetry {
          XCTAssertTrue(session.canRetryRecoveryAuthorization)
          XCTAssertFalse(session.canInspect)
          session.presentRecoveryRetryCredentials()
          await session.submit(dummy)
        }
        switch scenario {
        case .connectionLost, .emptyReply, .helperFailure, .manualRecovery, .preparedResumeMismatch:
          guard case .failed(let failure) = session.phase else { return XCTFail(scenario.title) }
          XCTAssertFalse(failure.plainDetail.contains("Nothing was changed"))
          XCTAssertFalse(session.canInspect)
          XCTAssertFalse(session.canRetryRecoveryAuthorization)
          if scenario != .manualRecovery { XCTAssertEqual(session.journal.checkpoints.count, 1) }
          if scenario == .preparedResumeMismatch {
            XCTAssertTrue(failure.headline.contains("saved checkpoint"))
            XCTAssertTrue(failure.plainDetail.contains("already prepared disk space"))
            XCTAssertTrue(try XCTUnwrap(failure.remedy).contains("do not delete the journal"))
            XCTAssertFalse(failure.replanAvailable)
          }
        case .completed:
          guard case .done = session.phase else { return XCTFail(scenario.title) }
        default:
          guard case .awaitingRecovery = session.phase else { return XCTFail(scenario.title) }
          if scenario == .success { XCTAssertEqual(session.journal.checkpoints.count, 3) }
          XCTAssertEqual(session.shutDown(), scenario != .shutdownFailure)
          XCTAssertTrue(
            try XCTUnwrap(session.shutdownMessage).contains(
              scenario == .shutdownFailure ? "Simulated shutdown failed" : "Simulation complete"))
        }
      }
    }

    func testMacOSVMFailureScenarioReachesTheStepsRetryAndSkip() async throws {
      for skips in [false, true] {
        let environment = InstallerSimulationEnvironment(scenario: .macOSVMFailure, delay: .zero)
        let session = InstallerSession(environment: environment)
        await session.inspect()
        await session.continueToPlan()
        session.continueToPlanReview()
        session.setAcknowledged(true)
        session.setMacOSVM(true)
        session.setMacOSVMExperimentalAcknowledged(true)
        XCTAssertNil(session.planInstallHold)
        session.approve()
        XCTAssertTrue(session.macOSVMApproved)
        session.presentInstallCredentials()
        await session.submit(
          try MachineOwnerAuthorization(
            username: "simulation", password: Data("simulation-only".utf8)))
        await waitUntil {
          if case .failed = session.macOSVMStep { return true }
          return false
        }
        guard case .preparingMacOSVM = session.phase,
          case .failed(let message) = session.macOSVMStep
        else {
          return XCTFail("expected the VM step to fail, got \(session.phase)")
        }
        XCTAssertTrue(message.contains("packing"), message)
        XCTAssertFalse(session.blocksQuit)
        if skips {
          session.skipMacOSVMStep()
          XCTAssertEqual(session.macOSVMStep, .skipped)
        } else {
          session.retryMacOSVMStep()
          await waitUntil { session.macOSVMStep == .finished }
          XCTAssertEqual(session.macOSVMStep, .finished)
        }
        guard case .awaitingRecovery = session.phase else {
          return XCTFail("expected the Recovery steps, got \(session.phase)")
        }
      }
    }

    func testMacOSVMFailureScenarioStartsOverAfterCheckingTheMacAgain() async throws {
      let environment = InstallerSimulationEnvironment(scenario: .macOSVMFailure, delay: .zero)
      func stages() async throws -> [MacOSVMProgress.Stage] {
        let seen = StageLog()
        try await environment.runMacOSVMStep { seen.append($0.stage) }
        return seen.stages
      }
      _ = try await environment.inspect()
      do {
        _ = try await stages()
        XCTFail("the first run must fail")
      } catch {}
      try await environment.downloadMacOSVMImage { _ in }
      let afterDownload = try await stages()
      XCTAssertFalse(afterDownload.contains(.downloading))

      _ = try await environment.inspect()
      do {
        _ = try await stages()
        XCTFail("the first run after checking again must fail again")
      } catch {}
      let fresh = try await stages()
      XCTAssertTrue(fresh.contains(.downloading))
    }

    func testExistingTransferScenarioWaitsForTheResizeAndStops() async throws {
      let environment = InstallerSimulationEnvironment(
        scenario: .macOSVMExistingTransfer, delay: .milliseconds(60))
      let session = InstallerSession(environment: environment)
      await session.inspect()
      await session.continueToPlan()
      session.continueToPlanReview()
      session.setAcknowledged(true)
      guard case .planReview(let plan, _) = session.phase else {
        return XCTFail("expected the plan review, got \(session.phase)")
      }
      XCTAssertNil(plan.fixedMacOSBytes)
      guard case .available(.reuse(let partition), _) = session.macOSVMAvailability else {
        return XCTFail(
          "the VM should reuse VMXFER, got \(String(describing: session.macOSVMAvailability))")
      }
      XCTAssertEqual(partition.deviceIdentifier, "disk0s5")
      session.setMacOSVM(true)
      session.setMacOSVMExperimentalAcknowledged(true)
      await waitUntil { session.prefetchState == .verified }
      XCTAssertNil(session.planInstallHold)
      session.approve()
      session.presentInstallCredentials()
      let submit = Task { @MainActor in
        await session.submit(
          try MachineOwnerAuthorization(
            username: "simulation", password: Data("simulation-only".utf8)))
      }
      await waitUntil { session.macOSVMDownload == .waitingForResize }
      XCTAssertEqual(session.macOSVMDownload, .waitingForResize)
      await waitUntil {
        if case .running = session.macOSVMDownload { return true }
        return session.macOSVMDownload == .finished
      }
      _ = await submit.result
      await waitUntil { session.canCancelMacOSVMStep }
      XCTAssertTrue(session.canCancelMacOSVMStep)
      session.cancelMacOSVMStep()
      XCTAssertTrue(session.blocksQuit)
      await waitUntil { !session.isStoppingMacOSVMStep }
      XCTAssertEqual(session.macOSVMStep, .skipped)
      XCTAssertFalse(session.blocksQuit)
      guard case .awaitingRecovery = session.phase else {
        return XCTFail("expected the Recovery steps, got \(session.phase)")
      }
    }

    private func waitUntil(_ condition: @MainActor () -> Bool) async {
      let deadline = ContinuousClock.now + .seconds(30)
      while ContinuousClock.now < deadline, !condition() {
        try? await Task.sleep(for: .milliseconds(10))
      }
    }

    func testFreeExtentCanGrowWithoutChangingMacOSOrTotalCapacity() async throws {
      let environment = InstallerSimulationEnvironment(scenario: .freeSpace, delay: .zero)
      let first = try await environment.preparePlan(omarchyBytes: nil, progress: { _ in })
      let next = try await environment.preparePlan(
        omarchyBytes: 600_000_000_000, progress: { _ in })
      guard case .plan(let initial) = first, case .plan(let larger) = next else {
        return XCTFail("Expected plans")
      }
      XCTAssertEqual(initial.diskTotalBytes, larger.diskTotalBytes)
      XCTAssertEqual(larger.omarchyBytes, 600_000_000_000)
      XCTAssertEqual(larger.macOSBytes(for: larger.omarchyBytes), 100_000_000_000)
      XCTAssertEqual(larger.unallocatedBytes(for: larger.omarchyBytes), 200_000_000_000)
      XCTAssertGreaterThan(larger.maximumBytes, initial.omarchyBytes + 100_000_000_000)
    }

    func testCancelledSimulationCannotPrepareOrExecute() async throws {
      let environment = InstallerSimulationEnvironment(scenario: .success, delay: .zero)
      environment.cancel()
      do {
        _ = try await environment.inspect()
        XCTFail("Cancelled simulation should stop")
      } catch { XCTAssertTrue(error is CancellationError) }
    }

    func testRecoveryRetryDoesNotReplayDiskWork() async throws {
      let environment = InstallerSimulationEnvironment(scenario: .recoveryRetry, delay: .zero)
      try environment.approve()
      let result = try await environment.execute(
        operation: .retryRecoveryAuthorization,
        authorization: MachineOwnerAuthorization(
          username: "simulation", password: Data("dummy".utf8)),
        encryptLinuxDisk: true,
        journal: { _ in XCTFail("Recovery retry must not simulate another disk write") })
      XCTAssertEqual(result.nextAction, .enterRecovery)
    }

    func testAPFSShrinkSimulationScenariosExposeExpectedElapsedAndThroughput() throws {
      let active = try XCTUnwrap(
        InstallerSimulationEnvironment(scenario: .apfsShrinkActive, delay: .zero)
          .simulatedShrinkDisplay)
      XCTAssertFalse(PlainLanguage.shouldShowResizeEscalation(elapsed: active.initialElapsed))
      XCTAssertGreaterThanOrEqual(active.initialElapsed, 4 * 60)
      let activeSample = try XCTUnwrap(active.throughput(atElapsed: active.initialElapsed))
      XCTAssertGreaterThan(activeSample, 100_000_000)
      XCTAssertTrue(
        PlainLanguage.diskActivitySummary(throughputBytesPerSecond: activeSample)
          .hasPrefix("Disk activity: active ("))

      let extendedActive = try XCTUnwrap(
        InstallerSimulationEnvironment(scenario: .apfsShrinkExtendedWaitActive, delay: .zero)
          .simulatedShrinkDisplay)
      XCTAssertTrue(
        PlainLanguage.shouldShowResizeEscalation(elapsed: extendedActive.initialElapsed))
      let extendedActiveSample = try XCTUnwrap(
        extendedActive.throughput(atElapsed: extendedActive.initialElapsed))
      XCTAssertTrue(
        PlainLanguage.diskActivitySummary(throughputBytesPerSecond: extendedActiveSample)
          .hasPrefix("Disk activity: active ("))

      let extendedQuiet = try XCTUnwrap(
        InstallerSimulationEnvironment(scenario: .apfsShrinkExtendedWaitQuiet, delay: .zero)
          .simulatedShrinkDisplay)
      XCTAssertTrue(
        PlainLanguage.shouldShowResizeEscalation(elapsed: extendedQuiet.initialElapsed))
      let quietSample = try XCTUnwrap(
        extendedQuiet.throughput(atElapsed: extendedQuiet.initialElapsed))
      XCTAssertLessThan(quietSample, 1_000_000)
      XCTAssertTrue(
        PlainLanguage.diskActivitySummary(throughputBytesPerSecond: quietSample)
          .hasPrefix("Disk activity: quiet ("))

      XCTAssertNil(
        InstallerSimulationEnvironment(scenario: .success, delay: .zero).simulatedShrinkDisplay)
    }

    func testSessionAppliesSimulatedShrinkDisplayOnlyWhileShrinking() async throws {
      let paused = PausedShrinkSimulationEnvironment(
        simulatedShrinkDisplay: SimulatedShrinkDisplay(
          initialElapsed: 35 * 60,
          throughputBytesPerSecond: 140_000_000,
          throughputJitterBytesPerSecond: 5_000_000
        ))
      let session = InstallerSession(environment: paused)
      await session.inspect()
      await session.continueToPlan()
      session.continueToPlanReview()
      session.setAcknowledged(true)
      session.approve()
      session.presentInstallCredentials()
      let dummy = try MachineOwnerAuthorization(
        username: "simulation", password: Data("simulation-only".utf8))

      let run = Task { await session.submit(dummy) }
      await paused.waitUntilShrinkEntered()
      // Drain main-actor journal hops.
      for _ in 0..<20 {
        if case .installing(let progress) = session.phase, progress.isShrinkingMacOS { break }
        try await Task.sleep(for: .milliseconds(10))
      }

      guard case .installing(let duringShrink) = session.phase else {
        paused.resumeShrink()
        await run.value
        return XCTFail("Expected installing phase while paused in shrink")
      }
      XCTAssertTrue(duringShrink.isShrinkingMacOS)
      XCTAssertEqual(duringShrink.simulatedShrinkDisplay, paused.simulatedShrinkDisplay)
      let shrinkStart = try XCTUnwrap(duringShrink.shrinkStartedAt)
      let elapsed = Date().timeIntervalSince(shrinkStart)
      XCTAssertTrue(PlainLanguage.shouldShowResizeEscalation(elapsed: elapsed))

      paused.resumeShrink()
      await run.value
      guard case .awaitingRecovery = session.phase else {
        return XCTFail("Expected awaitingRecovery after shrink finishes")
      }
    }

    func testBackgroundDownloadRunsOnDiskSelectionAndCancelsOnReinspect() async throws {
      let environment = InstallerSimulationEnvironment(
        scenario: .success, delay: .zero, simulatesBackgroundDownload: true)
      let session = InstallerSession(environment: environment)
      await session.inspect()
      await session.continueToPlan()
      session.continueToPlanReview()
      guard case .planReview = session.phase else {
        return XCTFail("Expected planReview while background download runs")
      }
      // Download starts on the disk-selection screen and holds Install until verified.
      session.setAcknowledged(true)
      for _ in 0..<20 {
        if case .downloading = session.prefetchState { break }
        try await Task.sleep(for: .milliseconds(5))
      }
      if case .downloading = session.prefetchState {
        XCTAssertEqual(session.planInstallHold, PlainLanguage.installHoldDownload)
      }
      // Changing disk size keeps the in-flight download running without discarding it.
      await session.replan(omarchyBytes: 200_000_000_000)
      XCTAssertNotEqual(session.prefetchState, .cancelled)
      // Re-inspecting (as on channel switch) discards the download cleanly.
      await session.inspect()
      XCTAssertEqual(session.prefetchState, .idle)
      // Starting again reaches .verified and unlocks Install.
      await session.continueToPlan()
      session.continueToPlanReview()
      session.setAcknowledged(true)
      for _ in 0..<100 {
        if session.prefetchState == .verified { break }
        try await Task.sleep(for: .milliseconds(10))
      }
      XCTAssertEqual(session.prefetchState, .verified)
      XCTAssertNil(session.planInstallHold)
    }
  }

  private final class PausedShrinkSimulationEnvironment: InstallerEnvironment, @unchecked Sendable {
    let base = InstallerSimulationEnvironment(scenario: .success, delay: .zero)
    let simulatedShrinkDisplay: SimulatedShrinkDisplay?
    private let lock = NSLock()
    private var entered = false
    private var resumed = false
    private var enterContinuations: [CheckedContinuation<Void, Never>] = []
    private var resumeContinuations: [CheckedContinuation<Void, Never>] = []

    init(simulatedShrinkDisplay: SimulatedShrinkDisplay?) {
      self.simulatedShrinkDisplay = simulatedShrinkDisplay
    }

    var isSimulation: Bool { true }
    var installationBlocked: Bool { base.installationBlocked }
    var engineSupported: Bool { base.engineSupported }
    var hasApprovedPlan: Bool { base.hasApprovedPlan }
    var helperStatus: HelperDisplay { base.helperStatus }
    func refreshHelperStatus() -> HelperDisplay { base.refreshHelperStatus() }
    func probeHelperStatus() async -> HelperDisplay { await base.probeHelperStatus() }
    func ensureHelper(
      _ authorization: MachineOwnerAuthorization, reenablingSwitchedOff: Bool
    ) async throws {
      try await base.ensureHelper(authorization, reenablingSwitchedOff: reenablingSwitchedOff)
    }
    func inspect() async throws -> HostDisplay { try await base.inspect() }
    func preparePlan(
      omarchyBytes: UInt64?, progress: @escaping @Sendable (AssetProgressUpdate) -> Void
    ) async throws -> PlanPreparationDisplay {
      try await base.preparePlan(omarchyBytes: omarchyBytes, progress: progress)
    }
    func approve() throws { try base.approve() }
    func discardApproval() { base.discardApproval() }

    func waitUntilShrinkEntered() async {
      await withCheckedContinuation { continuation in
        let already = lock.withLock { () -> Bool in
          if entered { return true }
          enterContinuations.append(continuation)
          return false
        }
        if already { continuation.resume() }
      }
    }

    func resumeShrink() {
      let pending = lock.withLock { () -> [CheckedContinuation<Void, Never>] in
        resumed = true
        defer { resumeContinuations.removeAll() }
        return resumeContinuations
      }
      for continuation in pending { continuation.resume() }
    }

    func execute(
      operation: InstallOperationKind, authorization: MachineOwnerAuthorization,
      encryptLinuxDisk: Bool, setUpMacOSVM: Bool, macOSVMAccount: MacOSVMAccount?,
      journal: @escaping @Sendable (Data) -> Void
    ) async throws -> CompletionDisplay {
      for (index, line) in InstallerSimulationEnvironment.journalLines.enumerated() {
        journal(line)
        if index == 3 {
          let waiters = lock.withLock { () -> [CheckedContinuation<Void, Never>] in
            entered = true
            defer { enterContinuations.removeAll() }
            return enterContinuations
          }
          for waiter in waiters { waiter.resume() }
          await withCheckedContinuation { continuation in
            let already = lock.withLock { () -> Bool in
              if resumed { return true }
              resumeContinuations.append(continuation)
              return false
            }
            if already { continuation.resume() }
          }
        }
      }
      return CompletionDisplay(
        nextAction: .enterRecovery, headline: PlainLanguage.doneHeadline,
        subheadline: PlainLanguage.nextActionMessage(.enterRecovery), verified: [],
        handoff: HandoffDisplay(
          headline: PlainLanguage.recoveryHeadline,
          steps: PlainLanguage.recoverySteps(for: [
            "enterOneTrueRecovery", "authenticateMachineOwner",
          ])))
    }
  }
  private final class StageLog: @unchecked Sendable {
    private let lock = NSLock()
    private var recorded: [MacOSVMProgress.Stage] = []
    func append(_ stage: MacOSVMProgress.Stage) { lock.withLock { recorded.append(stage) } }
    var stages: [MacOSVMProgress.Stage] { lock.withLock { recorded } }
  }
#endif
