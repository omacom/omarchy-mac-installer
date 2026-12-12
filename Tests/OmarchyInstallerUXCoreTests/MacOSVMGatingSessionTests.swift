#if os(macOS)
  import Foundation
  import OmarchyAppleInstallerTrustCore
  import OmarchyMacOSVM
  import RecoveryAccountCore
  import Testing

  @testable import OmarchyInstallerUXCore

  @MainActor
  @discardableResult
  private func eventually(
    timeout: Duration = .seconds(30), _ condition: @MainActor () -> Bool
  ) async -> Bool {
    let deadline = ContinuousClock.now + timeout
    while ContinuousClock.now < deadline {
      if condition() { return true }
      try? await Task.sleep(for: .milliseconds(10))
    }
    return condition()
  }

  private func settle() async {
    try? await Task.sleep(for: .milliseconds(150))
  }

  @MainActor
  struct MacOSVMGatingSessionTests {
    private static let expectedVerbatimDisclaimer =
      "macOS VM support has not been verified on this Mac model. The VM may fail to boot or some features may not work. This option does not include SEP integration or guarantee Apple Account or iMessage. Continue only if you want to try an experimental installation."

    private func authorization() throws -> MachineOwnerAuthorization {
      try MachineOwnerAuthorization(username: "owner", password: Data("owner-password".utf8))
    }

    private func reviewing(
      support: MacOSVMModelSupport,
      freeSpace: Bool = true
    ) async -> (InstallerSession, RecordingMacOSVMEnvironment) {
      let environment = RecordingMacOSVMEnvironment(
        macOSVMSupport: support, freeSpacePlan: freeSpace)
      let session = InstallerSession(environment: environment)
      await session.inspect()
      await session.continueToPlan()
      session.continueToPlanReview()
      session.setAcknowledged(true)
      return (session, environment)
    }

    @Test func qualifiedModelAllowsMacOSVMWithoutExperimentalBlock() async throws {
      let (session, environment) = await reviewing(support: .qualified)

      #expect(session.macOSVMModelSupport == .qualified)
      #expect(session.isMacOSVMModelEligible)
      #expect(!session.requiresMacOSVMExperimentalAcknowledgement)
      #expect(session.macOSVMUnverifiedDisclaimer == nil)
      #expect(!session.setsUpMacOSVM)
      #expect(session.canToggleMacOSVM)
      #expect(session.macOSVMUsername == "omarchy")
      #expect(session.macOSVMPassword == "omarchy")

      session.setMacOSVM(true)
      #expect(session.setsUpMacOSVM)
      #expect(session.planInstallHold == nil)
      #expect(
        session.macOSVMAccount == (try MacOSVMAccount(username: "omarchy", password: "omarchy")))

      session.approve()
      guard case .awaitingInstall = session.phase else {
        Issue.record("qualified model should approve without experimental opt-in")
        return
      }
      session.presentInstallCredentials()
      await session.submit(try authorization())
      let discards = environment.discardAuthorizationCount

      #expect(environment.lastSetUpMacOSVM == true)
      #expect(
        environment.lastMacOSVMAccount
          == (try MacOSVMAccount(username: "omarchy", password: "omarchy")))
      await eventually {
        if case .awaitingRecovery = session.phase { return true }
        return false
      }
      guard case .awaitingRecovery = session.phase else {
        Issue.record("expected awaitingRecovery after VM step, got \(session.phase)")
        return
      }
      #expect(session.macOSVMStep == .finished)
      #expect(environment.prepareTransferCount == 1)
      #expect(environment.runStepCount == 1)
      #expect(environment.discardAuthorizationCount == discards + 1)
    }

    @Test func eligibleUnverifiedModelDefaultsUncheckedAndRequiresExactDisclaimerOptIn()
      async throws
    {
      let (session, environment) = await reviewing(support: .unverified)

      #expect(session.macOSVMModelSupport == .unverified)
      #expect(session.isMacOSVMModelEligible)
      #expect(session.requiresMacOSVMExperimentalAcknowledgement)
      #expect(session.macOSVMUnverifiedDisclaimer == Self.expectedVerbatimDisclaimer)
      #expect(PlainLanguage.macOSVMUnverifiedDisclaimer == Self.expectedVerbatimDisclaimer)

      #expect(!session.setsUpMacOSVM)
      #expect(!session.macOSVMExperimentalAcknowledged)
      #expect(session.planInstallHold == nil)

      session.setMacOSVMExperimentalAcknowledged(true)
      #expect(!session.macOSVMExperimentalAcknowledged)

      session.setMacOSVM(true)
      #expect(session.setsUpMacOSVM)
      #expect(session.planInstallHold == PlainLanguage.macOSVMUnverifiedHold)
      #expect(session.macOSVMAccount == nil)
      session.approve()
      guard case .planReview = session.phase else {
        Issue.record("unverified model must not approve without experimental acknowledgement")
        return
      }

      session.setMacOSVMExperimentalAcknowledged(true)
      #expect(session.macOSVMExperimentalAcknowledged)
      session.setMacOSVM(false)
      #expect(!session.setsUpMacOSVM)
      #expect(!session.macOSVMExperimentalAcknowledged)
      #expect(session.planInstallHold == nil)

      session.setMacOSVM(true)
      #expect(session.planInstallHold == PlainLanguage.macOSVMUnverifiedHold)
      session.setMacOSVMExperimentalAcknowledged(true)
      #expect(session.planInstallHold == nil)
      #expect(
        session.macOSVMAccount == (try MacOSVMAccount(username: "omarchy", password: "omarchy")))

      session.approve()
      guard case .awaitingInstall = session.phase else {
        Issue.record("unverified model should approve after explicit experimental opt-in")
        return
      }
      session.presentInstallCredentials()
      await session.submit(try authorization())
      #expect(environment.lastSetUpMacOSVM == true)
      #expect(
        environment.lastMacOSVMAccount
          == (try MacOSVMAccount(username: "omarchy", password: "omarchy")))
    }

    @Test func unsupportedHardwareFailsClosedWithNoDeveloperBypass() async throws {
      let devProfile = InstallerBuildProfile.resolve(infoDictionary: [
        "OmarchyDeveloperBuild": true
      ])
      #expect(devProfile == .developer)
      #expect(
        MacOSVMHardwareEligibility.offeredSupport(
          .unsupported, developerBuild: devProfile == .developer) == .unsupported)

      let (session, environment) = await reviewing(support: .unsupported)

      #expect(session.macOSVMModelSupport == .unsupported)
      #expect(!session.isMacOSVMModelEligible)
      #expect(!session.requiresMacOSVMExperimentalAcknowledgement)
      #expect(session.macOSVMUnverifiedDisclaimer == nil)
      #expect(!session.canToggleMacOSVM)
      #expect(
        session.macOSVMAvailability == .unavailable(reason: PlainLanguage.macOSVMModelUnsupported))

      session.setMacOSVM(true)
      session.setMacOSVMExperimentalAcknowledged(true)
      session.setMacOSVMUsername("vmuser")
      #expect(!session.setsUpMacOSVM)
      #expect(!session.macOSVMExperimentalAcknowledged)
      #expect(session.macOSVMUsername == "omarchy")
      #expect(session.macOSVMAccount == nil)

      #expect(session.planInstallHold == nil)
      session.approve()
      session.presentInstallCredentials()
      await session.submit(try authorization())
      #expect(environment.lastSetUpMacOSVM == false)
      #expect(environment.lastMacOSVMAccount == nil)
      #expect(environment.prepareTransferCount == 0)
      #expect(environment.runStepCount == 0)
      guard case .awaitingRecovery = session.phase else {
        Issue.record("expected awaitingRecovery directly when macOS VM is unsupported")
        return
      }
    }

    @Test func invalidAccountHoldsInstallAndLocksOnceApproved() async throws {
      let (session, _) = await reviewing(support: .qualified)
      session.setMacOSVM(true)
      session.setMacOSVMUsername("Not Valid")
      #expect(session.planInstallHold == session.macOSVMUsernameIssue)
      #expect(session.macOSVMAccount == nil)
      session.approve()
      guard case .planReview = session.phase else {
        Issue.record("invalid account must not approve")
        return
      }
      session.setMacOSVMUsername("vmuser")
      session.setMacOSVMPassword("it's")
      #expect(session.macOSVMPasswordIssue != nil)
      #expect(session.planInstallHold == session.macOSVMPasswordIssue)
      #expect(session.macOSVMAccount == nil)
      session.approve()
      guard case .planReview = session.phase else {
        Issue.record("a password with an apostrophe must not approve")
        return
      }
      session.setMacOSVMPassword("s3cret pw")
      #expect(session.planInstallHold == nil)

      session.approve()
      guard case .awaitingInstall = session.phase else {
        Issue.record("valid account should approve")
        return
      }
      session.setMacOSVMUsername("other")
      session.setMacOSVMPassword("changed")
      #expect(
        session.macOSVMAccount == (try MacOSVMAccount(username: "vmuser", password: "s3cret pw")))
    }

    @Test func failedMacOSVMStepKeepsTheAuthorizationForRetryAndSkipDiscardsIt() async throws {
      let (session, environment) = await reviewing(support: .qualified)
      environment.runStepFailuresRemaining = 1
      session.setMacOSVM(true)
      session.approve()
      session.presentInstallCredentials()
      await session.submit(try authorization())
      let discards = environment.discardAuthorizationCount

      await eventually {
        if case .failed = session.macOSVMStep { return true }
        return false
      }
      guard case .preparingMacOSVM = session.phase, case .failed = session.macOSVMStep else {
        Issue.record("expected failed macOS VM step in preparingMacOSVM phase")
        return
      }
      #expect(environment.discardAuthorizationCount == discards)
      #expect(try await session.prepareRecoveryHandoffAndShutdown() == false)
      #expect(environment.handoffCount == 0)
      session.skipMacOSVMStep()
      #expect(session.macOSVMStep == .skipped)
      #expect(environment.discardAuthorizationCount == discards + 1)
      guard case .awaitingRecovery = session.phase else {
        Issue.record("skip should go to awaitingRecovery, got \(session.phase)")
        return
      }
    }
  }

  @MainActor
  struct MacOSVMSessionFlowTests {
    private func authorization() throws -> MachineOwnerAuthorization {
      try MachineOwnerAuthorization(username: "owner", password: Data("owner-password".utf8))
    }

    private func approvedWithVM(
      support: MacOSVMModelSupport = .qualified, freeSpace: Bool = true,
      configure: (RecordingMacOSVMEnvironment) -> Void = { _ in }
    ) async -> (InstallerSession, RecordingMacOSVMEnvironment) {
      let environment = RecordingMacOSVMEnvironment(
        macOSVMSupport: support, freeSpacePlan: freeSpace)
      if !freeSpace {
        environment.factsPartition = MacOSVMPartition(
          deviceIdentifier: "disk0s7", sizeBytes: 50_000_000_000)
      }
      configure(environment)
      let session = InstallerSession(environment: environment)
      await session.inspect()
      await session.continueToPlan()
      session.continueToPlanReview()
      session.setAcknowledged(true)
      session.setMacOSVM(true)
      if support == .unverified { session.setMacOSVMExperimentalAcknowledged(true) }
      session.setMacOSVMUsername("vmuser")
      session.setMacOSVMPassword("s3cret pw")
      session.approve()
      if case .awaitingInstall = session.phase {
      } else {
        Issue.record("the VM plan should approve, got \(session.phase)")
      }
      return (session, environment)
    }

    private func waitUntil(_ condition: @MainActor () -> Bool) async {
      let met = await eventually(condition)
      #expect(met, "timed out waiting for the session")
    }

    private func stepFailed(_ session: InstallerSession) -> Bool {
      if case .failed = session.macOSVMStep { return true }
      return false
    }

    @Test func recoveryAuthorizationRetryKeepsTheApprovedVMChoiceAndAccount() async throws {
      let (session, environment) = await approvedWithVM { environment in
        environment.executeErrors = [EngineXPCSubmissionError.recoveryAuthorizationFailed]
      }
      session.presentInstallCredentials()
      await session.submit(try authorization())
      guard case .failed(let failure) = session.phase, failure.retryRecoveryAvailable else {
        Issue.record("expected a retryable Recovery-authorization failure, got \(session.phase)")
        return
      }
      session.presentRecoveryRetryCredentials()
      await session.submit(try authorization())

      let account = try MacOSVMAccount(username: "vmuser", password: "s3cret pw")
      #expect(environment.executeOperations == [.install, .retryRecoveryAuthorization])
      #expect(environment.setUpHistory == [true, true])
      #expect(environment.accountHistory == [account, account])
      await waitUntil { environment.runStepCount == 1 }
      #expect(environment.runStepCount == 1)
    }

    @Test func shrinkPlanHoldsTheDownloadUntilTheResizeCheckpoint() async throws {
      let gate = OperationGate()
      let (session, environment) = await approvedWithVM(freeSpace: false) { environment in
        environment.runStepGate = gate
      }
      session.presentInstallCredentials()
      await session.submit(try authorization())
      await gate.waitUntilEntered()
      #expect(environment.downloadCount == 0)
      #expect(session.macOSVMDownload == .notStarted)
      await gate.release()
      await waitUntil { session.macOSVMStep == .finished }
      #expect(environment.downloadCount == 0)
    }

    @Test func shrinkPlanStartsTheDownloadAfterTheResizeCheckpoint() async throws {
      let gate = OperationGate()
      let journal = try JournalFixture.lines()
      let (session, environment) = await approvedWithVM(freeSpace: false) { environment in
        environment.runStepGate = gate
        environment.journalChunks = journal
      }
      #expect(!journal.isEmpty)
      session.presentInstallCredentials()
      await session.submit(try authorization())
      await waitUntil { environment.downloadCount == 1 }
      #expect(environment.downloadCount == 1)
      await gate.release()
    }

    @Test func freeSpacePlanStartsTheDownloadOnceCredentialsAreAccepted() async throws {
      let gate = OperationGate()
      let (session, environment) = await approvedWithVM { environment in
        environment.runStepGate = gate
      }
      session.presentInstallCredentials()
      await session.submit(try authorization())
      await waitUntil { environment.downloadCount == 1 }
      #expect(environment.downloadCount == 1)
      await gate.release()
    }

    @Test func quitIsRefusedWhileTheVMStepRunsAndAllowedOnceItFails() async throws {
      let gate = OperationGate()
      let (session, environment) = await approvedWithVM { environment in
        environment.runStepGate = gate
        environment.runStepFailuresRemaining = 1
      }
      session.presentInstallCredentials()
      await session.submit(try authorization())
      await gate.waitUntilEntered()
      guard case .preparingMacOSVM = session.phase else {
        Issue.record("expected preparingMacOSVM, got \(session.phase)")
        await gate.release()
        return
      }
      #expect(session.blocksQuit)
      #expect(session.holdsShutdownForMacOSVM)
      #expect(session.canCancelMacOSVMStep)
      await gate.release()
      await waitUntil { stepFailed(session) }
      #expect(!session.blocksQuit)
      #expect(!session.canCancelMacOSVMStep)
    }

    @Test func skippingAFailedVMStepGoesToRecoveryWithoutRerunning() async throws {
      let (session, environment) = await approvedWithVM { environment in
        environment.runStepFailuresRemaining = 1
      }
      session.presentInstallCredentials()
      await session.submit(try authorization())
      await waitUntil { stepFailed(session) }
      guard case .failed = session.macOSVMStep else {
        Issue.record("expected a failed VM step")
        return
      }
      session.skipMacOSVMStep()
      #expect(session.macOSVMStep == .skipped)
      guard case .awaitingRecovery = session.phase else {
        Issue.record("skip should go to awaitingRecovery, got \(session.phase)")
        return
      }
      await settle()
      #expect(environment.runStepCount == 1)
      #expect(environment.prepareTransferCount == 1)
      #expect(session.macOSVMStep == .skipped)
    }

    @Test func retryRerunsTheFailedStep() async throws {
      let (session, environment) = await approvedWithVM { environment in
        environment.runStepFailuresRemaining = 1
      }
      session.presentInstallCredentials()
      await session.submit(try authorization())
      await waitUntil { stepFailed(session) }
      session.retryMacOSVMStep()
      await waitUntil { session.macOSVMStep == .finished }
      #expect(environment.runStepCount == 2)
      #expect(environment.prepareTransferCount == 2)
    }

    @Test func stoppingARunningStepCancelsItAndGoesToRecovery() async throws {
      let gate = OperationGate()
      let (session, environment) = await approvedWithVM { environment in
        environment.runStepGate = gate
      }
      session.presentInstallCredentials()
      await session.submit(try authorization())
      await gate.waitUntilEntered()
      #expect(session.blocksQuit)
      let discards = environment.discardAuthorizationCount

      session.cancelMacOSVMStep()
      #expect(environment.discardAuthorizationCount == discards + 1)
      #expect(session.isStoppingMacOSVMStep)
      #expect(session.blocksQuit)
      #expect(session.holdsShutdownForMacOSVM)
      #expect(!session.canCancelMacOSVMStep)
      #expect(try await session.prepareRecoveryHandoffAndShutdown() == false)

      await gate.release()
      await waitUntil { environment.runStepCancelled }
      await waitUntil { !session.isStoppingMacOSVMStep }
      #expect(session.macOSVMStep == .skipped)
      #expect(!session.blocksQuit)
      #expect(!session.holdsShutdownForMacOSVM)
      guard case .awaitingRecovery = session.phase else {
        Issue.record("stopping should go to awaitingRecovery, got \(session.phase)")
        return
      }
      await settle()
      #expect(session.macOSVMStep == .skipped)
      #expect(try await session.prepareRecoveryHandoffAndShutdown() == false)
      #expect(environment.handoffCount == 1)
    }

    @Test func stoppingWhileVMXFERIsPreparedHoldsUntilTheHelperAnswers() async throws {
      let gate = OperationGate()
      let (session, environment) = await approvedWithVM { environment in
        environment.prepareTransferGate = gate
      }
      session.presentInstallCredentials()
      await session.submit(try authorization())
      await gate.waitUntilEntered()
      #expect(session.canCancelMacOSVMStep)

      session.cancelMacOSVMStep()
      await settle()
      #expect(session.isStoppingMacOSVMStep)
      #expect(session.blocksQuit)
      #expect(session.holdsShutdownForMacOSVM)
      #expect(!session.shutDown())
      guard case .preparingMacOSVM = session.phase else {
        Issue.record("the page must wait for the disk work, got \(session.phase)")
        await gate.release()
        return
      }

      await gate.release()
      await waitUntil { !session.isStoppingMacOSVMStep }
      #expect(session.macOSVMStep == .skipped)
      #expect(!session.blocksQuit)
      #expect(environment.runStepCount == 0)
      guard case .awaitingRecovery = session.phase else {
        Issue.record("expected awaitingRecovery once the request ended, got \(session.phase)")
        return
      }
    }

    @Test func anInstallConfWithoutTheVMLineSkipsTheStep() async throws {
      let (session, environment) = await approvedWithVM { environment in
        environment.completionMacOSVMRecorded = false
      }
      session.presentInstallCredentials()
      await session.submit(try authorization())
      await settle()
      #expect(session.macOSVMStep == .skipped)
      #expect(environment.prepareTransferCount == 0)
      #expect(environment.runStepCount == 0)
      #expect(environment.discardAuthorizationCount >= 1)
      guard case .awaitingRecovery = session.phase else {
        Issue.record("expected the Recovery steps, got \(session.phase)")
        return
      }
    }

    @Test func aFailureBeforeSubmissionDropsTheApprovedVMChoice() async throws {
      let (session, environment) = await approvedWithVM { environment in
        environment.executeErrors = [InstallerPreSubmissionFailure(CancellationError())]
      }
      #expect(session.macOSVMApproved)
      session.presentInstallCredentials()
      await session.submit(try authorization())
      guard case .failed = session.phase else {
        Issue.record("expected a failure, got \(session.phase)")
        return
      }
      #expect(!session.macOSVMApproved)
      #expect(environment.discardAuthorizationCount >= 1)
    }

    @Test func anEngineRefusalWithTheDiskUnchangedDropsTheApprovedVMChoice() async throws {
      let (session, _) = await approvedWithVM { environment in
        environment.executeErrors = [
          EngineXPCSubmissionError.engineFailed(
            EngineFailureNotice(
              reason: .approvedSpaceChanged, exitStatus: 1, diskUnchanged: true,
              summary: "approved extent changed"))
        ]
      }
      session.presentInstallCredentials()
      await session.submit(try authorization())
      guard case .failed = session.phase else {
        Issue.record("expected a failure, got \(session.phase)")
        return
      }
      #expect(!session.macOSVMApproved)
    }

    @Test func stoppingIsOnlyOfferedWhileTheStepRuns() async throws {
      let (session, environment) = await approvedWithVM { environment in
        environment.runStepFailuresRemaining = 1
      }
      #expect(!session.canCancelMacOSVMStep)
      session.cancelMacOSVMStep()
      guard case .awaitingInstall = session.phase else {
        Issue.record("stop must be a no-op before the step, got \(session.phase)")
        return
      }
      session.presentInstallCredentials()
      await session.submit(try authorization())
      let discards = environment.discardAuthorizationCount
      await waitUntil { stepFailed(session) }
      session.cancelMacOSVMStep()
      #expect(stepFailed(session))
      #expect(environment.discardAuthorizationCount == discards)
    }

    @Test func stoppingWhileTheStepFollowsTheDownloadStopsTheDownloadToo() async throws {
      let downloadGate = OperationGate()
      let (session, environment) = await approvedWithVM { environment in
        environment.downloadGate = downloadGate
      }
      session.presentInstallCredentials()
      await session.submit(try authorization())
      await downloadGate.waitUntilEntered()
      await waitUntil { environment.prepareTransferCount == 1 }
      await waitUntil { session.macOSVMStep == .running(environment.downloadProgress) }
      #expect(environment.runStepCount == 0)
      session.cancelMacOSVMStep()
      #expect(session.macOSVMDownload == .stopped)
      #expect(session.isStoppingMacOSVMStep)
      await downloadGate.release()
      await waitUntil { environment.downloadCancelled }
      await waitUntil { !session.isStoppingMacOSVMStep }
      #expect(session.macOSVMStep == .skipped)
      await settle()
      #expect(environment.runStepCount == 0)
      #expect(session.macOSVMDownload == .stopped)
    }

    @Test func aStepStartedWhileTheDownloadRunsWaitsForItThenRestores() async throws {
      let downloadGate = OperationGate()
      let (session, environment) = await approvedWithVM { environment in
        environment.downloadGate = downloadGate
      }
      session.presentInstallCredentials()
      await session.submit(try authorization())
      await downloadGate.waitUntilEntered()
      await waitUntil { session.macOSVMStep == .running(environment.downloadProgress) }
      #expect(environment.runStepCount == 0)
      await downloadGate.release()
      await waitUntil { session.macOSVMStep == .finished }
      #expect(environment.runStepCount == 1)
      #expect(session.macOSVMDownload == .finished)
    }

    @Test func skippingAfterAVMXFERFailureStopsTheDownloadStillInFlight() async throws {
      let downloadGate = OperationGate()
      let (session, environment) = await approvedWithVM { environment in
        environment.downloadGate = downloadGate
        environment.prepareTransferFailuresRemaining = 1
      }
      session.presentInstallCredentials()
      await session.submit(try authorization())
      await downloadGate.waitUntilEntered()
      await waitUntil { stepFailed(session) }
      guard case .running = session.macOSVMDownload else {
        Issue.record("the download should still run, got \(session.macOSVMDownload)")
        await downloadGate.release()
        return
      }
      session.skipMacOSVMStep()
      #expect(session.macOSVMDownload == .stopped)
      #expect(!session.blocksQuit)
      await downloadGate.release()
      await waitUntil { environment.downloadCancelled }
      await settle()
      #expect(session.macOSVMDownload == .stopped)
      #expect(environment.runStepCount == 0)
    }

    @Test func quittingStopsTheStepAndTheDownload() async throws {
      let gate = OperationGate()
      let (session, environment) = await approvedWithVM { environment in
        environment.runStepGate = gate
      }
      session.presentInstallCredentials()
      await session.submit(try authorization())
      await gate.waitUntilEntered()
      let discards = environment.discardAuthorizationCount
      session.cancelMacOSVMStepOnQuit()
      #expect(environment.discardAuthorizationCount == discards + 1)
      await gate.release()
      await waitUntil { environment.runStepCancelled }
      await settle()
      guard case .running(let progress) = session.macOSVMStep else {
        Issue.record("the cancelled run must not change the step, got \(session.macOSVMStep)")
        return
      }
      #expect(progress.stage != .packing)
    }

    @Test func aStagedTransferDownloadsNothing() async throws {
      let (session, environment) = await approvedWithVM { environment in
        environment.factsStaged = true
        environment.factsPartition = MacOSVMPartition(
          deviceIdentifier: "disk0s7", sizeBytes: 50_000_000_000)
      }
      #expect(session.macOSVMFacts?.transferAlreadyStaged == true)
      session.presentInstallCredentials()
      await session.submit(try authorization())
      await waitUntil { session.macOSVMStep == .finished }
      #expect(environment.downloadCount == 0)
      #expect(session.macOSVMDownload == .notStarted)
    }

    @Test func aFailedInstallStopsTheDownload() async throws {
      let downloadGate = OperationGate()
      let (session, environment) = await approvedWithVM { environment in
        environment.downloadGate = downloadGate
        environment.executeErrors = [EngineXPCSubmissionError.connectionFailed]
      }
      session.presentInstallCredentials()
      await session.submit(try authorization())
      guard case .failed = session.phase else {
        Issue.record("expected a failed install, got \(session.phase)")
        return
      }
      #expect(session.macOSVMDownload == .stopped)
      #expect(environment.runStepCount == 0)
      await downloadGate.waitUntilEntered()
      await downloadGate.release()
      await waitUntil { environment.downloadCancelled }
      await settle()
      #expect(session.macOSVMDownload == .stopped)
    }

    @Test func rejectedCredentialsStopTheDownloadAndKeepTheApproval() async throws {
      let downloadGate = OperationGate()
      let (session, environment) = await approvedWithVM { environment in
        environment.downloadGate = downloadGate
        environment.executeErrors = [EngineXPCSubmissionError.machineOwnerCredentialsRejected]
      }
      session.presentInstallCredentials()
      await session.submit(try authorization())
      guard case .awaitingInstall = session.phase else {
        Issue.record("rejected credentials reopen the sheet, got \(session.phase)")
        return
      }
      #expect(session.macOSVMDownload == .stopped)
      #expect(session.macOSVMApproved)
      await downloadGate.waitUntilEntered()
      await downloadGate.release()
      await waitUntil { environment.downloadCancelled }
      await settle()
      #expect(session.macOSVMDownload == .stopped)
    }

    @Test func anInstallThatSkipsTheRecoveryHandoffShowsTheStepSkipped() async throws {
      let (session, environment) = await approvedWithVM { environment in
        environment.completionAction = .verifyInstalledSystem
      }
      session.presentInstallCredentials()
      let discards = environment.discardAuthorizationCount
      await session.submit(try authorization())
      guard case .done = session.phase else {
        Issue.record("expected done, got \(session.phase)")
        return
      }
      #expect(session.macOSVMStep == .skipped)
      #expect(environment.discardAuthorizationCount == discards + 1)
      await settle()
      #expect(environment.runStepCount == 0)
      if case .running = session.macOSVMDownload {
        Issue.record("the download must stop with the step")
      }
    }

    @Test func theVMChoiceSurvivesAReplanAndEditPlan() async throws {
      let environment = RecordingMacOSVMEnvironment(macOSVMSupport: .unverified)
      let session = InstallerSession(environment: environment)
      await session.inspect()
      await session.continueToPlan()
      session.continueToPlanReview()
      session.setMacOSVM(true)
      session.setMacOSVMExperimentalAcknowledged(true)
      await session.replan(omarchyBytes: 250_000_000_000)
      #expect(session.setsUpMacOSVM)
      #expect(session.macOSVMExperimentalAcknowledged)
      session.setAcknowledged(true)
      #expect(session.planInstallHold == nil)
      session.approve()
      #expect(session.macOSVMApproved)
      session.editPlan()
      guard case .planReview = session.phase else {
        Issue.record("edit plan returns to the review, got \(session.phase)")
        return
      }
      #expect(!session.macOSVMApproved)
      #expect(session.setsUpMacOSVM)
      #expect(session.macOSVMExperimentalAcknowledged)
    }

    @Test func aReplanThatRulesTheVMOutHoldsTheInstall() async throws {
      let environment = RecordingMacOSVMEnvironment(macOSVMSupport: .qualified)
      let session = InstallerSession(environment: environment)
      await session.inspect()
      await session.continueToPlan()
      session.continueToPlanReview()
      session.setMacOSVM(true)
      await session.replan(omarchyBytes: 100_000_000_000)
      session.setAcknowledged(true)
      #expect(session.setsUpMacOSVM)
      let availability = try #require(session.macOSVMAvailability)
      #expect(!availability.isAvailable)
      #expect(availability.text.hasPrefix("Give Omarchy at least"))
      #expect(session.planInstallHold == availability.text)
      session.approve()
      guard case .planReview = session.phase else {
        Issue.record("an unavailable VM must not approve, got \(session.phase)")
        return
      }
      session.setMacOSVM(false)
      #expect(session.planInstallHold == nil)
    }

    @Test func reinspectionClearsTheVMChoiceAccountAndApproval() async throws {
      let environment = RecordingMacOSVMEnvironment(macOSVMSupport: .qualified)
      let session = InstallerSession(environment: environment)
      await session.inspect()
      await session.continueToPlan()
      session.continueToPlanReview()
      session.setAcknowledged(true)
      session.setMacOSVM(true)
      session.setMacOSVMUsername("vmuser")
      session.setMacOSVMPassword("s3cret pw")
      session.approve()
      #expect(session.macOSVMApproved)
      let discards = environment.discardAuthorizationCount
      await session.inspect()
      #expect(!session.setsUpMacOSVM)
      #expect(!session.macOSVMApproved)
      #expect(session.macOSVMFacts == nil)
      #expect(session.macOSVMUsername == MacOSVMAccount.defaultUsername)
      #expect(session.macOSVMPassword == MacOSVMAccount.defaultPassword)
      #expect(session.macOSVMStep == .notRequested)
      #expect(environment.discardAuthorizationCount == discards + 1)
    }

    @Test func unavailableVMRefusesTheTickAndNilFactsKeepItUnavailable() async {
      let environment = RecordingMacOSVMEnvironment(macOSVMSupport: .qualified)
      environment.factsAvailable = false
      let session = InstallerSession(environment: environment)
      await session.inspect()
      await session.continueToPlan()
      session.continueToPlanReview()
      session.setAcknowledged(true)
      #expect(session.macOSVMFacts == nil)
      session.setMacOSVM(true)
      #expect(!session.setsUpMacOSVM)
      #expect(!session.canToggleMacOSVM)
    }

    @Test func publicBuildsTreatUnverifiedAsUnsupported() {
      #expect(
        MacOSVMHardwareEligibility.offeredSupport(.unverified, developerBuild: false)
          == .unsupported)
      #expect(
        MacOSVMHardwareEligibility.offeredSupport(.unverified, developerBuild: true)
          == .unverified)
      #expect(
        MacOSVMHardwareEligibility.offeredSupport(.qualified, developerBuild: false) == .qualified)
      #expect(
        MacOSVMHardwareEligibility.offeredSupport(.unsupported, developerBuild: true)
          == .unsupported)
    }

    @Test func freeSpacePlanBudgetsMacOSWorkSpaceFromTheReservedFreeSpace() {
      func plan(macOSFree: UInt64) -> PlanDisplay {
        PlanDisplay(
          diskTotalBytes: 900_000_000_000, omarchyBytes: 200_000_000_000,
          bindingDigest: "sha256:" + String(repeating: "a", count: 64),
          minimumBytes: 80_000_000_000, maximumBytes: 700_000_000_000,
          fixedMacOSBytes: 100_000_000_000, macOSFreeBeforeAllocationBytes: macOSFree,
          macOSVMSupport: .qualified)
      }
      let facts = MacOSVMHostFacts(
        transferPartition: nil, transferAlreadyStaged: false, macOSFreeBytes: 300_000_000_000)
      let refused = InstallerSession.macOSVMAvailability(
        plan: plan(macOSFree: 59_000_000_000), facts: facts)
      #expect(!refused.isAvailable)
      #expect(refused.text.hasPrefix("Needs 60 GB free in macOS while it works"))
      #expect(
        InstallerSession.macOSVMAvailability(
          plan: plan(macOSFree: MacOSVMBudget.workBytes), facts: facts
        ).isAvailable)
    }
  }

  private final class RecordingMacOSVMEnvironment: InstallerEnvironment, @unchecked Sendable {
    private struct State {
      var approved = false
      var lastSetUpMacOSVM: Bool?
      var lastMacOSVMAccount: MacOSVMAccount?
      var prepareTransferCount = 0
      var prepareTransferFailuresRemaining = 0
      var runStepCount = 0
      var runStepFailuresRemaining = 0
      var runStepCancelled = false
      var downloadCount = 0
      var downloadCancelled = false
      var discardAuthorizationCount = 0
      var handoffCount = 0
      var executeOperations = [InstallOperationKind]()
      var setUpHistory = [Bool]()
      var accountHistory = [MacOSVMAccount?]()
      var executeErrors = [any Error]()
      var journalChunks = [Data]()
      var completionAction = InstallerNextAction.enterRecovery
      var runStepGate: OperationGate?
      var prepareTransferGate: OperationGate?
      var completionMacOSVMRecorded = true
      var downloadGate: OperationGate?
      var factsAvailable = true
      var factsPartition: MacOSVMPartition?
      var factsStaged = false
    }

    private let lock = NSLock()
    private var state = State()
    private func locked<T>(_ body: (inout State) throws -> T) rethrows -> T {
      try lock.withLock { try body(&state) }
    }

    let macOSVMSupport: MacOSVMModelSupport
    let freeSpacePlan: Bool
    let downloadProgress = MacOSVMProgress(stage: .downloading, fraction: 0.5)

    init(macOSVMSupport: MacOSVMModelSupport, freeSpacePlan: Bool = true) {
      self.macOSVMSupport = macOSVMSupport
      self.freeSpacePlan = freeSpacePlan
    }

    var lastSetUpMacOSVM: Bool? { locked { $0.lastSetUpMacOSVM } }
    var lastMacOSVMAccount: MacOSVMAccount? { locked { $0.lastMacOSVMAccount } }
    var prepareTransferCount: Int { locked { $0.prepareTransferCount } }
    var runStepCount: Int { locked { $0.runStepCount } }
    var runStepCancelled: Bool { locked { $0.runStepCancelled } }
    var downloadCount: Int { locked { $0.downloadCount } }
    var downloadCancelled: Bool { locked { $0.downloadCancelled } }
    var discardAuthorizationCount: Int { locked { $0.discardAuthorizationCount } }
    var handoffCount: Int { locked { $0.handoffCount } }
    var executeOperations: [InstallOperationKind] { locked { $0.executeOperations } }
    var setUpHistory: [Bool] { locked { $0.setUpHistory } }
    var accountHistory: [MacOSVMAccount?] { locked { $0.accountHistory } }
    var prepareTransferFailuresRemaining: Int {
      get { locked { $0.prepareTransferFailuresRemaining } }
      set { locked { $0.prepareTransferFailuresRemaining = newValue } }
    }
    var runStepFailuresRemaining: Int {
      get { locked { $0.runStepFailuresRemaining } }
      set { locked { $0.runStepFailuresRemaining = newValue } }
    }
    var executeErrors: [any Error] {
      get { locked { $0.executeErrors } }
      set { locked { $0.executeErrors = newValue } }
    }
    var journalChunks: [Data] {
      get { locked { $0.journalChunks } }
      set { locked { $0.journalChunks = newValue } }
    }
    var completionAction: InstallerNextAction {
      get { locked { $0.completionAction } }
      set { locked { $0.completionAction = newValue } }
    }
    var runStepGate: OperationGate? {
      get { locked { $0.runStepGate } }
      set { locked { $0.runStepGate = newValue } }
    }
    var prepareTransferGate: OperationGate? {
      get { locked { $0.prepareTransferGate } }
      set { locked { $0.prepareTransferGate = newValue } }
    }
    var completionMacOSVMRecorded: Bool {
      get { locked { $0.completionMacOSVMRecorded } }
      set { locked { $0.completionMacOSVMRecorded = newValue } }
    }
    var downloadGate: OperationGate? {
      get { locked { $0.downloadGate } }
      set { locked { $0.downloadGate = newValue } }
    }
    var factsAvailable: Bool {
      get { locked { $0.factsAvailable } }
      set { locked { $0.factsAvailable = newValue } }
    }
    var factsPartition: MacOSVMPartition? {
      get { locked { $0.factsPartition } }
      set { locked { $0.factsPartition = newValue } }
    }
    var factsStaged: Bool {
      get { locked { $0.factsStaged } }
      set { locked { $0.factsStaged = newValue } }
    }

    var installationBlocked: Bool { false }
    var engineSupported: Bool { true }
    var hasApprovedPlan: Bool { locked { $0.approved } }
    var helperStatus: HelperDisplay { HelperDisplay(status: .current) }
    func refreshHelperStatus() -> HelperDisplay { helperStatus }
    func probeHelperStatus() async -> HelperDisplay { helperStatus }
    func ensureHelper(_ authorization: MachineOwnerAuthorization, reenablingSwitchedOff: Bool)
      async throws
    {}

    private static let recoveryTarget = RecoveryAccountTarget(
      volumeName: "Omarchy",
      systemUUID: "11111111-1111-4111-8111-111111111111",
      dataUUID: "22222222-2222-4222-8222-222222222222",
      groupUUID: "33333333-3333-4333-8333-333333333333",
      prebootUUID: "44444444-4444-4444-8444-444444444444")

    func inspectRecoveryAccount() async throws -> RecoveryAccountReply? {
      RecoveryAccountReply(ticket: "ticket", target: Self.recoveryTarget)
    }

    func prepareRecoveryHandoff(ticket: String) async throws -> RecoveryAccountReply {
      locked { $0.handoffCount += 1 }
      return RecoveryAccountReply(ticket: ticket, target: Self.recoveryTarget)
    }

    func inspect() async throws -> HostDisplay {
      HostDisplay(chipAndSpace: "Simulated Mac · 464 GB free", supported: true)
    }

    func preparePlan(
      omarchyBytes: UInt64?,
      progress: @escaping @Sendable (AssetProgressUpdate) -> Void
    ) async throws -> PlanPreparationDisplay {
      progress(AssetProgressUpdate(stage: .planning))
      return .plan(
        PlanDisplay(
          diskTotalBytes: 900_000_000_000,
          omarchyBytes: omarchyBytes ?? 200_000_000_000,
          bindingDigest: "sha256:" + String(repeating: "a", count: 64),
          minimumBytes: 80_000_000_000,
          maximumBytes: 700_000_000_000,
          fixedMacOSBytes: freeSpacePlan ? 100_000_000_000 : nil,
          macOSVMSupport: macOSVMSupport))
    }

    func approve() throws { locked { $0.approved = true } }
    func discardApproval() { locked { $0.approved = false } }

    func macOSVMHostFacts() async -> MacOSVMHostFacts? {
      let (available, partition, staged) = locked {
        ($0.factsAvailable, $0.factsPartition, $0.factsStaged)
      }
      guard available else { return nil }
      return MacOSVMHostFacts(
        transferPartition: partition, transferAlreadyStaged: staged,
        macOSFreeBytes: 300_000_000_000,
        transferAvailableBytes: partition.map { _ in 200_000_000_000 })
    }

    func downloadMacOSVMImage(progress: @escaping @Sendable (MacOSVMProgress) -> Void) async throws
    {
      let gate = locked {
        $0.downloadCount += 1
        return $0.downloadGate
      }
      if let gate {
        progress(downloadProgress)
        await gate.wait()
        if Task.isCancelled {
          locked { $0.downloadCancelled = true }
          throw CancellationError()
        }
      }
      progress(MacOSVMProgress(stage: .downloading, fraction: 1))
    }

    func prepareMacOSVMTransfer() async throws {
      if let gate = locked({ $0.prepareTransferGate }) {
        await gate.wait()
      }
      let fails = locked {
        $0.prepareTransferCount += 1
        guard $0.prepareTransferFailuresRemaining > 0 else { return false }
        $0.prepareTransferFailuresRemaining -= 1
        return true
      }
      if fails { throw AccountSetupFailure("Simulated VMXFER failure") }
    }

    func runMacOSVMStep(progress: @escaping @Sendable (MacOSVMProgress) -> Void) async throws {
      let gate = locked {
        $0.runStepCount += 1
        return $0.runStepGate
      }
      if let gate {
        await gate.wait()
        if Task.isCancelled {
          locked { $0.runStepCancelled = true }
          progress(MacOSVMProgress(stage: .packing, fraction: 0.9))
          throw CancellationError()
        }
      }
      let fails = locked {
        guard $0.runStepFailuresRemaining > 0 else { return false }
        $0.runStepFailuresRemaining -= 1
        return true
      }
      if fails { throw AccountSetupFailure("Simulated VM step failure") }
      progress(MacOSVMProgress(stage: .restoring, fraction: 1))
      progress(MacOSVMProgress(stage: .done))
    }

    func discardMacOSVMAuthorization() {
      locked { $0.discardAuthorizationCount += 1 }
    }

    func execute(
      operation: InstallOperationKind,
      authorization: MachineOwnerAuthorization,
      encryptLinuxDisk: Bool,
      setUpMacOSVM: Bool,
      macOSVMAccount: MacOSVMAccount?,
      journal: @escaping @Sendable (Data) -> Void
    ) async throws -> CompletionDisplay {
      _ = authorization
      _ = encryptLinuxDisk
      let recorded = completionMacOSVMRecorded
      let (chunks, error, action) = locked { state -> ([Data], (any Error)?, InstallerNextAction) in
        state.executeOperations.append(operation)
        state.setUpHistory.append(setUpMacOSVM)
        state.accountHistory.append(macOSVMAccount)
        state.lastSetUpMacOSVM = setUpMacOSVM
        state.lastMacOSVMAccount = macOSVMAccount
        let error = state.executeErrors.isEmpty ? nil : state.executeErrors.removeFirst()
        return (state.journalChunks, error, state.completionAction)
      }
      for chunk in chunks { journal(chunk) }
      if let error { throw error }
      let handoff: HandoffDisplay? =
        action == .enterRecovery
        ? HandoffDisplay(
          headline: PlainLanguage.recoveryHeadline,
          steps: PlainLanguage.recoverySteps(for: [
            "enterOneTrueRecovery", "authenticateMachineOwner",
          ])) : nil
      return CompletionDisplay(
        nextAction: action,
        headline: PlainLanguage.recoveryHeadline,
        subheadline: PlainLanguage.nextActionMessage(action),
        verified: [],
        handoff: handoff,
        macOSVMRecorded: recorded || !setUpMacOSVM)
    }
  }
#endif
