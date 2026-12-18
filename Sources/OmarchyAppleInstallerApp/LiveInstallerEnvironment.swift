import AppKit
import Foundation
import OmarchyAppleInstallerTrustCore
import OmarchyInstallerUXCore
import OmarchyMacOSVM

/// The real installer environment.
///
/// It owns the trust objects the screens must never see — the host inspection,
/// the engine transcripts, the prepared plan, the review, the approval, and the
/// release configuration — and hands the UI only render-only display models.
/// Approval is always rebuilt from the retained review, never from a display
/// model, and no credential is ever stored here.
final class LiveInstallerEnvironment: InstallerEnvironment, @unchecked Sendable {
  private let lock = NSLock()
  private var hostInspection: AppleSiliconHostInspection?
  private var engineInspection: ValidatedEngineTranscript?
  private var engineInspectionTranscript: Data?
  private var engineInspectionFailure: String?
  private var planReview: InstallerPlanReview?
  private var preparedPlan: PreparedInstallerPlanExecution?
  private var planApproval: CandidateBoundPlanApproval?
  private var reusableAssets: PreparedInstallerAssets?
  private var releaseConfiguration: InstallerReleaseConfiguration?
  private let buildProfile = InstallerBuildProfile.current
  private var selectedLane = ReleaseChannel.stable.rawValue
  private let prefetch = PayloadPrefetchOrchestrator()
  private var plannedPayload: StagedInstallerArtifact?
  private var planMacOSVMSupport: MacOSVMModelSupport = .unsupported
  private var planMacOSFreeBytes: UInt64?
  private var macOSVMResumeStore: String?
  private var macOSVMAuthorization: MachineOwnerAuthorization?
  private var macOSVMAuthorizationGeneration = UUID()

  private func accountClient() throws -> AuthenticatedEngineXPCSubmitter {
    let configuration = try InstallerReleaseConfigurationLocator().loadFromMainBundle()
    return try AuthenticatedEngineXPCSubmitter(
      machServiceName: configuration.helperMachServiceName,
      helperCodeSigningRequirement: configuration.helperCodeSigningRequirement)
  }

  func inspectRecoveryAccount() async throws -> RecoveryAccountReply? {
    guard refreshHelperStatus().isReady else { return nil }
    // Never wake a stopped incompatible helper during this optional startup
    // check (including package-managed builds whose older helper may predate
    // `removalFinalization`).
    let observation = await StartupHelperWorkProbe(
      submitter: InstallerHelperSetup.submitter
    ).observeDetailed()
    guard !StartupHelperWorkProbe.shouldSkipOptionalRecoveryLookup(observation: observation) else {
      return nil
    }
    // A helper another build installed refuses this app until helper setup
    // replaces it; until then it has no installation to report.
    guard await probeHelperStatus().isCurrent else { return nil }
    let reply = try await accountClient().recoveryAccount(action: "inspect")
    return reply.target == nil ? nil : reply
  }

  func prepareRecoveryHandoff(ticket: String) async throws -> RecoveryAccountReply {
    try await accountClient().recoveryAccount(action: "handoff", ticket: ticket)
  }

  func openStartupDisk() -> Bool {
    NSWorkspace.shared.open(
      URL(fileURLWithPath: "/System/Library/PreferencePanes/StartupDisk.prefPane"))
  }

  var payloadPrefetchRequired: Bool { true }

  func macOSVMHostFacts() async -> MacOSVMHostFacts? {
    let (support, host, planFree) = lock.withLock {
      (planMacOSVMSupport, hostInspection, planMacOSFreeBytes)
    }
    guard support != .unsupported, let host else {
      return nil
    }
    let store = host.storage.physicalStoreIdentifier
    let free = planFree ?? host.storage.containerFreeBytes
    return await Task.detached {
      MacOSVMStepRunner.hostFacts(physicalStore: store, macOSFreeBytes: free)
    }.value
  }

  func downloadMacOSVMImage(progress: @escaping @Sendable (MacOSVMProgress) -> Void) async throws {
    let support = lock.withLock { planMacOSVMSupport }
    guard support != .unsupported else {
      throw MacOSVMStepRunner.Failure(message: PlainLanguage.macOSVMModelUnsupported)
    }
    try await Self.detached { try await MacOSVMStepRunner.download(progress: progress) }
  }

  func authorizeMacOSVMResume(store: String, authorization: MachineOwnerAuthorization) throws {
    try lock.withLock {
      guard let host = hostInspection,
        try MacOSVMTransferPartitionPlanner.validatePhysicalStore(
          host.storage.physicalStoreIdentifier) == store
      else { throw InstallerAppError.hostChanged }
      macOSVMResumeStore = store
      macOSVMAuthorization = authorization
    }
  }

  func prepareMacOSVMTransfer() async throws {
    let store = try macOSVMPhysicalStore()
    try await Self.detached { [self] in
      try await MacOSVMStepRunner.prepareTransfer(physicalStore: store) { physicalStore in
        try await self.ensureMacOSVMTransferPartition(physicalStore: physicalStore)
      }
    }
  }

  func runMacOSVMStep(progress: @escaping @Sendable (MacOSVMProgress) -> Void) async throws {
    let store = try macOSVMPhysicalStore()
    try await Self.detached { [self] in
      try await MacOSVMStepRunner.run(
        physicalStore: store,
        ensureTransferPartition: { physicalStore in
          try await self.ensureMacOSVMTransferPartition(physicalStore: physicalStore)
        },
        progress: progress)
    }
  }

  func discardMacOSVMAuthorization() {
    lock.withLock {
      macOSVMResumeStore = nil
      macOSVMAuthorization = nil
      macOSVMAuthorizationGeneration = UUID()
    }
  }

  var holdsMacOSVMAuthorization: Bool { lock.withLock { macOSVMAuthorization != nil } }

  func holdingMacOSVMAuthorization<Result>(
    _ authorization: MachineOwnerAuthorization, setUpMacOSVM: Bool,
    keep: (Result) -> Bool = { _ in true },
    during run: () async throws -> Result
  ) async throws -> Result {
    discardMacOSVMAuthorization()
    let generation = lock.withLock { macOSVMAuthorizationGeneration }
    let result = try await run()
    if setUpMacOSVM, keep(result) {
      lock.withLock {
        guard macOSVMAuthorizationGeneration == generation else { return }
        macOSVMAuthorization = authorization
      }
    }
    return result
  }

  private func ensureMacOSVMTransferPartition(physicalStore: String) async throws -> String {
    guard let authorization = lock.withLock({ macOSVMAuthorization }) else {
      throw MacOSVMStepRunner.Failure(message: PlainLanguage.macOSVMNeedsAuthorization)
    }
    guard await probeHelperStatus().isCurrent else {
      throw MacOSVMStepRunner.Failure(
        message:
          "The privileged helper couldn’t be reached to create the VMXFER partition. Make sure this build’s helper is installed and try again."
      )
    }
    do {
      let configuration =
        try lock.withLock { releaseConfiguration }
        ?? InstallerReleaseConfigurationLocator().loadFromMainBundle()
      let submitter = try AuthenticatedEngineXPCSubmitter(
        machServiceName: configuration.helperMachServiceName,
        helperCodeSigningRequirement: configuration.helperCodeSigningRequirement)
      let reply = try await submitter.ensureMacOSVMTransferPartition(
        physicalStore: physicalStore, authorization: authorization)
      guard let deviceIdentifier = reply.deviceIdentifier else {
        throw MacOSVMStepRunner.Failure(
          message: reply.message ?? "The VMXFER partition couldn’t be created.")
      }
      return deviceIdentifier
    } catch let error as MacOSVMStepRunner.Failure {
      throw error
    } catch let error as MacOSVMTransferPartitionFailure {
      throw MacOSVMStepRunner.Failure(message: error.message)
    } catch let error as EngineXPCSubmissionError {
      switch error {
      case .connectionFailed, .helperUnresponsive, .notSubmitted:
        throw MacOSVMStepRunner.Failure(
          message:
            "The privileged helper couldn’t be reached to create the VMXFER partition. Make sure this build’s helper is installed and try again."
        )
      case .machineOwnerCredentialsRejected:
        throw MacOSVMStepRunner.Failure(
          message:
            "The helper didn’t accept the administrator name or password for VMXFER. Retry, or skip the macOS VM. \(PlainLanguage.macOSVMLater)"
        )
      case .helperRejected:
        throw MacOSVMStepRunner.Failure(
          message:
            "The helper refused to create the VMXFER partition. It only does so right after it installed Omarchy on this disk, so if it restarted since, retrying won’t help: skip the macOS VM. \(PlainLanguage.macOSVMLater)"
        )
      default:
        throw MacOSVMStepRunner.Failure(
          message: "The privileged helper couldn’t create the VMXFER partition.")
      }
    } catch {
      throw MacOSVMStepRunner.Failure(
        message: "The VMXFER partition wasn’t created (\(error.localizedDescription)).")
    }
  }

  private func macOSVMPhysicalStore() throws -> String {
    let (support, host, resuming) = lock.withLock {
      (planMacOSVMSupport, hostInspection, macOSVMResumeStore != nil && macOSVMAuthorization != nil)
    }
    guard support != .unsupported || resuming, let host else {
      throw MacOSVMStepRunner.Failure(message: PlainLanguage.macOSVMModelUnsupported)
    }
    return host.storage.physicalStoreIdentifier
  }

  private static func detached(_ work: @escaping @Sendable () async throws -> Void) async throws {
    let task = Task.detached { try await work() }
    try await withTaskCancellationHandler {
      try await task.value
    } onCancel: {
      task.cancel()
    }
  }

  var payloadPrefetchState: PayloadPrefetchState {
    prefetch.currentState()
  }
  // MARK: Fail-closed gates

  var installationBlocked: Bool {
    lock.withLock {
      guard let hostInspection else {
        return true
      }
      if case .blocked = hostInspection.eligibility {
        return true
      }
      return false
    }
  }

  var engineSupported: Bool {
    lock.withLock { engineInspection?.support == .supported }
  }

  var hasApprovedPlan: Bool {
    lock.withLock {
      preparedPlan != nil && planApproval != nil && releaseConfiguration != nil
    }
  }

  var helperStatus: HelperDisplay {
    InstallerHelperSetup.display
  }

  // MARK: Inspection

  func inspect() async throws -> HostDisplay {
    let gate = HostInspectionGate(
      observeHelperWork: {
        await StartupHelperWorkProbe(submitter: InstallerHelperSetup.submitter).observeWork()
      },
      detectActiveResize: {
        await Task.detached(priority: .userInitiated) {
          ActiveAPFSResizeDetector().detect()
        }.value
      },
      inspectHost: {
        try await Task.detached(priority: .userInitiated) {
          try AppleSiliconHostInspector().inspect()
        }.value
      },
      inspectTrappedTopology: { host in
        await Task.detached(priority: .userInitiated) {
          AppleSiliconHostInspector().trappedTopology(
            physicalStoreIdentifier: host.storage.physicalStoreIdentifier
          )
        }.value
      },
      inspectEngine: { _ in
        let inspection = try await EngineInspectionRunner().inspect()
        return HostInspectionGate.EngineInspectionOutput(
          validated: inspection.validated,
          transcript: inspection.transcript
        )
      }
    )

    let outcome = try await gate.run(
      engineUnavailableMessage: PlainLanguage.engineUnavailable,
      engineIdentityMismatchMessage: PlainLanguage.engineIdentityMismatch
    )

    switch outcome {
    case .activeWork(let helperWorking, let activeResize):
      resetInspectionState()
      let targetKind: ActiveResizeTargetKind
      if let store = activeResize?.storeIdentifier {
        targetKind = await Task.detached(priority: .userInitiated) {
          ResizeActivityMonitor.classifyTarget(store)
        }.value
      } else {
        targetKind = .unknown
      }
      return HostDisplay(
        chipAndSpace: "",
        supported: false,
        activeWork: ActiveWorkDisplay(
          helperWorking: helperWorking,
          activeResizePID: activeResize?.pid,
          activeResizeStartTime: activeResize?.startTime,
          activeResizeStoreIdentifier: activeResize?.storeIdentifier,
          activeResizeTarget: targetKind
        )
      )

    case .helperWorkUnknown(let reason):
      resetInspectionState()
      return HostDisplay(
        chipAndSpace: "",
        supported: false,
        workStateUnknown: true,
        workStateUnknownReason: reason
      )

    case .trappedContainer(let host, let topology, _, let canRecoverViaRemoval):
      resetInspectionState(host: host)
      let chipAndFreeSpace =
        "\(host.identity.chip) · \(PlainLanguage.bytes(host.storage.containerFreeBytes)) free"
      let displayTopology: TrappedContainerTopology
      switch topology {
      case .directToRecovery:
        displayTopology = .directToRecovery
      case .middlePartitionsPresent:
        displayTopology = .middlePartitionsPresent
      case .unexpectedLayout:
        displayTopology = .unexpectedLayout
      case .unreadable:
        displayTopology = .unreadable
      }
      let notchBlockedByLowFreeSpace =
        !canRecoverViaRemoval
        && HostInspectionGate.trappedNotchBlockedByLowFreeSpace(
          partitionSize: host.storage.physicalStoreSizeBytes,
          containerCeiling: host.storage.containerCeilingBytes,
          containerFreeBytes: host.storage.containerFreeBytes
        )
      return HostDisplay(
        chipAndSpace: chipAndFreeSpace,
        chipAndFreeSpace: chipAndFreeSpace,
        supported: false,
        trappedContainer: TrappedContainerDisplay(
          containerBytes: host.storage.containerCeilingBytes,
          partitionBytes: host.storage.physicalStoreSizeBytes,
          trappedBytes: host.storage.trappedContainerBytes,
          containerFreeBytes: host.storage.containerFreeBytes,
          notchBlockedByLowFreeSpace: notchBlockedByLowFreeSpace,
          physicalStoreIdentifier: host.storage.physicalStoreIdentifier,
          canRecoverViaRemoval: canRecoverViaRemoval,
          topology: displayTopology
        ),
        powerButtonGuide: MacPowerButtonGuide(
          deviceIdentifier: host.identity.deviceIdentifier, modelIdentifier: host.identity.model)
      )

    case .inspected(let host, let engine, let transcript, let engineFailure):
      resetInspectionState(
        host: host,
        engine: engine,
        transcript: transcript,
        engineFailure: engineFailure
      )

      var unsupportedModel: UnsupportedModelDisplay?
      let modelRefused = engine?.support == .unsupported
      if modelRefused {
        unsupportedModel = UnsupportedModelDisplay(
          deviceIdentifier: host.identity.deviceIdentifier,
          modelIdentifier: host.identity.model,
          supportedDeviceIdentifiers: await supportedDeviceIdentifiers()
        )
      }

      return display(
        host: host, engine: engine, engineFailure: engineFailure,
        unsupportedModel: unsupportedModel)
    }
  }

  private func resetInspectionState(
    host: AppleSiliconHostInspection? = nil,
    engine: ValidatedEngineTranscript? = nil,
    transcript: Data? = nil,
    engineFailure: String? = nil
  ) {
    lock.withLock {
      hostInspection = host
      engineInspection = engine
      engineInspectionTranscript = transcript
      engineInspectionFailure = engineFailure
      planReview = nil
      preparedPlan = nil
      planApproval = nil
      reusableAssets = nil
      releaseConfiguration = nil
      planMacOSVMSupport = .unsupported
      planMacOSFreeBytes = nil
      macOSVMAuthorization = nil
      macOSVMAuthorizationGeneration = UUID()
    }
    cancelPayloadPrefetch()
  }

  /// The signed catalog's model list for the unsupported-Mac message. Any
  /// failure (offline, unsigned, rolled back) just leaves the list out.
  private func supportedDeviceIdentifiers() async -> [String]? {
    guard let configuration = try? InstallerReleaseConfigurationLocator().loadFromMainBundle(),
      let workspace = try? installerWorkspace()
    else {
      return nil
    }
    let channel = ReleaseChannelPreference().resolve(configuration: configuration)
    // Unreadable or unsafe rollback state shows no list rather than skipping
    // the rollback check.
    let previouslyAccepted: AcceptedCatalogIdentity?
    do {
      previouslyAccepted = try AcceptedCatalogIdentityStore(
        directory: workspace.state,
        channel: channel
      ).load()
    } catch {
      return nil
    }
    return try? await InstallerReleaseAssetCoordinator().supportedDeviceIdentifiers(
      configuration: configuration,
      channel: channel,
      validationTime: Date(),
      previouslyAcceptedCatalog: previouslyAccepted
    )
  }

  /// Every channel's catalog, checked side by side for this Mac. A channel
  /// whose rollback state cannot be read counts as unverifiable rather than
  /// skipping the rollback check.
  func channelAvailability() async -> [ReleaseChannel: ReleaseChannelAvailability] {
    guard let host = lock.withLock({ hostInspection }) else { return [:] }
    let deviceIdentifier = host.identity.deviceIdentifier
    let everyChannelFailed = { (error: any Error) in
      Dictionary(
        uniqueKeysWithValues: ReleaseChannel.allCases.map {
          ($0, ReleaseChannelAvailability(checkError: error))
        })
    }
    let configuration: InstallerReleaseConfiguration
    do {
      configuration = try InstallerReleaseConfigurationLocator().loadFromMainBundle()
    } catch {
      return everyChannelFailed(error)
    }
    // A sealed catalog answers for every channel alike, so it says nothing
    // about what each channel offers.
    guard configuration.sealedCatalogDocuments == nil else { return [:] }
    let stateDirectory: URL
    do {
      stateDirectory = try installerWorkspace().state
    } catch {
      return everyChannelFailed(error)
    }
    return await withTaskGroup(
      of: (ReleaseChannel, ReleaseChannelAvailability).self
    ) { group in
      for channel in ReleaseChannel.allCases {
        group.addTask {
          let previouslyAccepted: AcceptedCatalogIdentity?
          do {
            previouslyAccepted = try AcceptedCatalogIdentityStore(
              directory: stateDirectory,
              channel: channel
            ).load()
          } catch {
            return (channel, ReleaseChannelAvailability(checkError: error))
          }
          return (
            channel,
            await InstallerReleaseAssetCoordinator().availability(
              configuration: configuration,
              channel: channel,
              deviceIdentifier: deviceIdentifier,
              validationTime: Date(),
              previouslyAcceptedCatalog: previouslyAccepted
            )
          )
        }
      }
      var result = [ReleaseChannel: ReleaseChannelAvailability]()
      for await (channel, availability) in group {
        result[channel] = availability
      }
      return result
    }
  }

  // MARK: Plan preparation

  func preparePlan(
    omarchyBytes: UInt64?,
    progress: @escaping @Sendable (AssetProgressUpdate) -> Void
  ) async throws -> PlanPreparationDisplay {
    let (host, hasTranscript) = lock.withLock {
      let retained = (hostInspection, engineInspectionTranscript != nil)
      planReview = nil
      preparedPlan = nil
      planApproval = nil
      releaseConfiguration = nil
      planMacOSVMSupport = .unsupported
      planMacOSFreeBytes = nil
      macOSVMAuthorization = nil
      macOSVMAuthorizationGeneration = UUID()
      return retained
    }

    guard let host, hasTranscript else {
      throw InstallerAppError.inspectionRequired
    }

    progress(AssetProgressUpdate(stage: .fetchingCatalog))

    let configuration = try InstallerReleaseConfigurationLocator()
      .loadFromMainBundle()
    let workspace = try installerWorkspace()
    let channel = ReleaseChannelPreference().resolve(configuration: configuration)
    let catalogStore = AcceptedCatalogIdentityStore(
      directory: workspace.state,
      channel: channel
    )
    let previouslyAcceptedCatalog = try catalogStore.load()
    let validationTime = Date()

    let collector = StagingProgressCollector(publish: progress)
    let release = try await InstallerReleaseAssetCoordinator()
      .prepareRelease(
        InstallerReleasePreparationRequest(
          host: host,
          configuration: configuration,
          channel: channel,
          validationTime: validationTime,
          previouslyAcceptedCatalog: previouslyAcceptedCatalog,
          installerVersion: InstallerVersion.current(),
          stagingDirectory: workspace.staging
        ),
        progress: { event in
          collector.record(event)
        },
        previouslyPrepared: lock.withLock { reusableAssets },
        includePayload: false,
        onCatalogValidated: { try catalogStore.store($0) }
      )
    lock.withLock {
      reusableAssets = release.assets
      selectedLane = channel.rawValue
    }
    // The payload is pinned by the verified catalog and does not depend on the
    // plan, so it downloads while the engine checks the Mac and the owner picks
    // a size. The session cancels it if this preparation fails.
    beginPayloadPrefetch(release.assets.payload)

    progress(
      AssetProgressUpdate(stage: .inspectingEngine, rows: collector.rows())
    )

    // Sampled before the engine reads free space, so a download that moves on
    // during inspection only makes the reserve more cautious.
    let payloadBytesOnDisk = prefetch.bytesOnDisk(for: release.assets.payload)
    let planningReserve = release.assets.planningReserveBytes(
      payloadBytesOnDisk: payloadBytesOnDisk)
    let freshHost = try await Task.detached(priority: .userInitiated) {
      try AppleSiliconHostInspector().inspect()
    }.value
    guard freshHost.identity == host.identity else { throw InstallerAppError.hostChanged }
    if freshHost.storage.trappedContainerBytes > 0 {
      throw InstallerPlanPreparationError.trappedMacOSContainer(
        partitionSizeBytes: freshHost.storage.physicalStoreSizeBytes,
        containerCeilingBytes: freshHost.storage.containerCeilingBytes
      )
    }
    let stagedEngine = release.assets.engine
    let archive = try PinnedAsahiEngineArchive(
      fileURL: stagedEngine.fileURL,
      expectedDigest: stagedEngine.artifact.expectedDigest,
      expectedSizeBytes: stagedEngine.artifact.expectedSizeBytes
    )
    let signedInspection = try await EngineInspectionRunner().inspect(archive)
    guard
      signedInspection.validated.deviceIdentifier
        == host.identity.deviceIdentifier,
      signedInspection.validated.support == .supported,
      let inventory = signedInspection.validated.inventory
    else {
      throw InstallerPlanPreparationError.unsupportedDevice(
        host.identity.deviceIdentifier
      )
    }

    progress(AssetProgressUpdate(stage: .planning, rows: collector.rows()))

    // Existing installs are never replaced or joined: report them and let
    // the session refuse.
    let existing = Self.existingInstalls(in: signedInspection.validated)
    if !existing.isEmpty {
      return .existingInstallChoice(existing)
    }
    let recommendation = try InstallerAllocationRecommendation(
      inventory: inventory,
      targetBytes: omarchyBytes ?? InstallerAllocationRecommendation.balancedTargetBytes,
      reservedBytes: planningReserve,
      snapshotConstraint: {
        APFSSnapshotInspector().constraint(in: host.storage)
      }
    )
    let candidate = recommendation.candidate
    let requestedLengthBytes = recommendation.requestedLengthBytes

    let prepared = try await InstallerPlanPreparationCoordinator()
      .prepareExecution(
        InstallerPlanPreparationRequest(
          host: host,
          release: release,
          configuration: configuration,
          inspectionTranscript: signedInspection.transcript,
          candidate: candidate,
          requestedLengthBytes: requestedLengthBytes,
          validationTime: validationTime,
          previouslyAcceptedCatalog: previouslyAcceptedCatalog,
          scratchDirectory: workspace.scratch
        )
      )

    let macOSVMSupport = MacOSVMHardwareEligibility.offeredSupport(
      release.assets.installer.macOSVMSupport,
      developerBuild: buildProfile == .developer
    )

    lock.withLock {
      preparedPlan = prepared
      planReview = prepared.review
      releaseConfiguration = configuration
      planMacOSVMSupport = macOSVMSupport
      planMacOSFreeBytes =
        freshHost.storage.containerFreeBytes
        - min(freshHost.storage.containerFreeBytes, planningReserve)
    }

    return .plan(
      Self.planDisplay(
        review: prepared.review, host: freshHost, recommendation: recommendation,
        reservedBytes: planningReserve,
        macOSVMSupport: macOSVMSupport
      ))
  }

  // MARK: Approval

  /// The confirmation is rebuilt field by field from the retained review — the
  /// same values the Exact plan panel rendered — and `approve(confirming:)`
  /// re-checks every one of them.
  func approve() throws {
    let review = lock.withLock { planReview }

    guard let review else {
      throw InstallerAppError.approvalUnavailable
    }
    let confirmation = InstallerOwnerPlanConfirmation(
      bindingDigest: review.identity.bindingDigest,
      planDigest: review.plan.planDigest,
      deviceIdentifier: review.plan.deviceIdentifier,
      storeIdentifier: review.plan.storeIdentifier,
      sourceIdentifier: review.plan.sourceIdentifier,
      offsetBytes: review.plan.offsetBytes,
      lengthBytes: review.plan.lengthBytes,
      requiredHumanSteps: review.plan.requiredHumanSteps
    )
    do {
      let approval = try review.approve(confirming: confirmation)
      lock.withLock { planApproval = approval }
    } catch {
      lock.withLock { planApproval = nil }
      throw error
    }
  }

  func discardApproval() {
    lock.withLock { planApproval = nil }
  }

  // MARK: Helper

  func refreshHelperStatus() -> HelperDisplay {
    helperStatus
  }

  func probeHelperStatus() async -> HelperDisplay {
    let observation = await StartupHelperWorkProbe(
      submitter: InstallerHelperSetup.submitter
    ).observeDetailed()
    if let passive = StartupHelperWorkProbe.passiveHelperStatus(
      observation: observation,
      canInstall: InstallerHelperSetup.canInstall
    ) {
      return HelperDisplay(status: passive, canInstall: InstallerHelperSetup.canInstall)
    }
    return await InstallerHelperSetup.probeDisplay()
  }

  func ensureHelper(
    _ authorization: MachineOwnerAuthorization, reenablingSwitchedOff: Bool
  ) async throws {
    try await InstallerHelperSetup.ensure(
      authorization, reenablingSwitchedOff: reenablingSwitchedOff)
  }

  // MARK: Shutdown

  /// The graceful route: the same Apple Event the Apple menu sends. Apps with
  /// unsaved work can still object, and nothing here needs the privileged
  /// helper.
  func requestShutdown() -> Bool {
    let target = NSAppleEventDescriptor(
      bundleIdentifier: "com.apple.loginwindow"
    )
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

  func cancelPayloadPrefetch() {
    lock.withLock { plannedPayload = nil }
    prefetch.cancel()
  }

  func restartPayloadPrefetch() {
    guard let payload = lock.withLock({ plannedPayload }) else { return }
    // A failed or cancelled download of the same digest starts afresh; a
    // running one is left alone.
    prefetch.begin(payload: payload)
  }

  func prefetchPayload(
    progress: @escaping @Sendable (PayloadPrefetchState) -> Void
  ) async throws {
    try await prefetch.waitUntilVerified(progress: progress)
  }

  func waitUntilPayloadVerified() async throws {
    try await prefetch.waitUntilVerified(progress: { _ in })
  }

  private func beginPayloadPrefetch(_ payload: StagedInstallerArtifact) {
    lock.withLock { plannedPayload = payload }
    prefetch.begin(payload: payload)
  }

  private func recordInstallConf(
    configuration: InstallerReleaseConfiguration,
    plan: ValidatedEnginePlan,
    authorization: MachineOwnerAuthorization,
    encrypt: Bool,
    macOSVM: Bool,
    macOSVMAccount: MacOSVMAccount?
  ) async -> InstallConfHandoff {
    let lane = lock.withLock { selectedLane }
    guard
      let conf = try? InstallConf(
        encrypt: encrypt, lane: lane, macOSVM: macOSVM,
        macOSVMAccount: macOSVM ? macOSVMAccount : nil)
    else {
      return .notRecorded
    }
    do {
      let submitter = try AuthenticatedEngineXPCSubmitter(
        machServiceName: configuration.helperMachServiceName,
        helperCodeSigningRequirement: configuration.helperCodeSigningRequirement
      )
      let helper = AuthorizedInstallConfESPHelper(
        submitter: submitter,
        authorization: authorization
      )
      return await InstallConfESPWriter(helper: helper).record(
        conf,
        storeIdentifier: plan.storeIdentifier,
        offsetBytes: plan.offsetBytes,
        lengthBytes: plan.lengthBytes
      )
    } catch {
      return .notRecorded
    }
  }

  // MARK: Execution

  func execute(
    operation: InstallOperationKind,
    authorization: MachineOwnerAuthorization,
    encryptLinuxDisk: Bool,
    setUpMacOSVM: Bool,
    macOSVMAccount: MacOSVMAccount?,
    journal: @escaping @Sendable (Data) -> Void
  ) async throws -> CompletionDisplay {
    guard buildProfile.allowsEncryption || !encryptLinuxDisk else {
      throw InstallerPreSubmissionFailure(
        NSError(
          domain: "OmarchyPrivateTest", code: 1,
          userInfo: [
            NSLocalizedDescriptionKey: "This private M3 test supports plain installation only."
          ]
        ))
    }
    let executionStarted = ProcessInfo.processInfo.systemUptime
    let (prepared, approval, configuration, host, macOSVMSupport) = lock.withLock {
      (preparedPlan, planApproval, releaseConfiguration, hostInspection, planMacOSVMSupport)
    }

    guard !setUpMacOSVM || macOSVMSupport != .unsupported else {
      throw InstallerPreSubmissionFailure(
        NSError(
          domain: "OmarchyMacOSVM", code: 1,
          userInfo: [
            NSLocalizedDescriptionKey: PlainLanguage.macOSVMModelUnsupported
          ]
        ))
    }

    guard let prepared, let approval, let configuration, let host else {
      throw InstallerPreSubmissionFailure(InstallerAppError.approvalUnavailable)
    }

    let confirmedMacOSVMLine: ((InstallerExecutionProgress, InstallConfHandoff?)) -> Bool = {
      $0.1?.recordedMacOSVM == true
    }
    let (progress, installConf) = try await holdingMacOSVMAuthorization(
      authorization, setUpMacOSVM: setUpMacOSVM, keep: confirmedMacOSVMLine
    ) { () async throws -> (InstallerExecutionProgress, InstallConfHandoff?) in
      let handoffDirectory: URL
      do {
        let currentHost = try AppleSiliconHostInspector().inspect()
        guard currentHost.identity.deviceIdentifier == host.identity.deviceIdentifier else {
          throw InstallerAppError.hostChanged
        }
        handoffDirectory = try installerWorkspace().handoff
      } catch {
        throw InstallerPreSubmissionFailure(error)
      }

      let coordinator = InstallerExecutionCoordinator()
      let shrinkTracker = LiveInstallShrinkTracker()
      let trackedJournal: @Sendable (Data) -> Void = { chunk in
        shrinkTracker.consume(chunk)
        journal(chunk)
      }
      let progress: InstallerExecutionProgress
      do {
        switch operation {
        case .install:
          progress = try await coordinator.execute(
            prepared,
            approval: approval,
            configuration: configuration,
            handoffDirectory: handoffDirectory,
            machineOwnerAuthorization: authorization,
            journalProgress: trackedJournal
          )
        case .retryRecoveryAuthorization:
          progress = try await coordinator.retryRecoveryAuthorization(
            prepared,
            approval: approval,
            configuration: configuration,
            handoffDirectory: handoffDirectory,
            machineOwnerAuthorization: authorization,
            journalProgress: trackedJournal
          )
        }
      } catch let EngineXPCSubmissionError.engineFailed(notice) {
        EngineFailureUserLog.write(notice, operation: String(describing: operation))
        throw EngineXPCSubmissionError.engineFailed(notice)
      }
      let handoffOperation: EngineHandoffOperation =
        operation == .retryRecoveryAuthorization ? .retryRecoveryAuthorization : .install
      guard
        InstallConfRecordPolicy.shouldRecord(
          operation: handoffOperation, nextAction: progress.nextAction)
      else {
        return (progress, nil)
      }
      let installConf = await recordInstallConf(
        configuration: configuration,
        plan: prepared.review.plan,
        authorization: authorization,
        encrypt: encryptLinuxDisk,
        macOSVM: setUpMacOSVM,
        macOSVMAccount: macOSVMAccount
      )
      if operation == .install {
        let elapsed = ProcessInfo.processInfo.systemUptime - executionStarted
        let nonShrinkSeconds = max(0, elapsed - shrinkTracker.totalShrinkSeconds)
        InstallationTimingHistory.recordCompleted(seconds: nonShrinkSeconds)
      }
      return (progress, installConf)
    }
    return Self.completionDisplay(
      progress, installConf: installConf ?? .recorded, macOSVMRequested: setUpMacOSVM,
      macOSVMRecorded: installConf?.recordedMacOSVM == true)
  }

  // MARK: Display mapping

  private func display(
    host: AppleSiliconHostInspection,
    engine: ValidatedEngineTranscript?,
    engineFailure: String?,
    unsupportedModel: UnsupportedModelDisplay?
  ) -> HostDisplay {
    let blocked: Bool
    if case .blocked = host.eligibility {
      blocked = true
    } else {
      blocked = false
    }

    let existing = Self.existingInstalls(in: engine)
    let space = existing.isEmpty ? Self.spaceCheck(engine: engine, host: host) : nil
    let chipAndFreeSpace =
      "\(host.identity.chip) · \(PlainLanguage.bytes(host.storage.containerFreeBytes)) free"
    var chipAndSpace = chipAndFreeSpace
    if case .fits(let maximumBytes) = space {
      chipAndSpace += " · up to \(PlainLanguage.bytes(maximumBytes)) for Omarchy"
    }

    return HostDisplay(
      chipAndSpace: chipAndSpace,
      chipAndFreeSpace: chipAndFreeSpace,
      supported: !blocked && engine?.support == .supported,
      blockingReason: blockingReason(host: host, engineFailure: engineFailure),
      existingInstalls: existing,
      spaceShortfall: space?.shortfall,
      unsupportedModel: unsupportedModel,
      powerButtonGuide: MacPowerButtonGuide(
        deviceIdentifier: host.identity.deviceIdentifier, modelIdentifier: host.identity.model)
    )
  }

  private enum SpaceCheck {
    case fits(maximumBytes: UInt64)
    case shortfall(InstallerAllocationRecommendationError)

    var shortfall: InstallerAllocationRecommendationError? {
      if case .shortfall(let error) = self { error } else { nil }
    }
  }

  /// Runs the allocation recommendation on the bundled engine's inventory, so
  /// a disk that cannot hold Omarchy is reported before the catalog is fetched
  /// or the release downloaded. The handoff reserve is not known yet, so this
  /// can only be more generous than the check after the download.
  private static func spaceCheck(
    engine: ValidatedEngineTranscript?,
    host: AppleSiliconHostInspection
  ) -> SpaceCheck? {
    guard engine?.support == .supported, let inventory = engine?.inventory else {
      return nil
    }
    do {
      let recommendation = try InstallerAllocationRecommendation(
        inventory: inventory,
        snapshotConstraint: { APFSSnapshotInspector().constraint(in: host.storage) }
      )
      return .fits(maximumBytes: recommendation.maximumBytes)
    } catch let error as InstallerAllocationRecommendationError {
      return .shortfall(error)
    } catch {
      return nil
    }
  }

  /// Existing Omarchy installs the bundled engine's inventory reports as
  /// replace candidates. Read at the welcome stage, so the installer can
  /// refuse before it fetches the catalog or downloads anything.
  static func existingInstalls(
    in engine: ValidatedEngineTranscript?
  ) -> [ExistingInstallDisplay] {
    guard let inventory = engine?.inventory else {
      return []
    }
    return inventory.candidates
      .filter { $0.kind == "replace" }
      .map { existing in
        ExistingInstallDisplay(
          sourceIdentifier: existing.sourceIdentifier,
          sizeDescription: PlainLanguage.bytes(existing.lengthBytes)
        )
      }
  }

  private func blockingReason(
    host: AppleSiliconHostInspection,
    engineFailure: String?
  ) -> String? {
    if case .blocked(let reason) = host.eligibility {
      return reason
    }
    return engineFailure
  }

  static func planDisplay(
    review: InstallerPlanReview,
    host: AppleSiliconHostInspection,
    recommendation: InstallerAllocationRecommendation,
    reservedBytes: UInt64 = 0,
    macOSVMSupport: MacOSVMModelSupport = .unsupported
  ) -> PlanDisplay {
    let length = review.plan.lengthBytes
    let total =
      review.plan.candidateKind == "free"
      ? host.storage.containerSizeBytes + recommendation.candidate.lengthBytes
      : max(host.storage.containerSizeBytes, length)

    return PlanDisplay(
      diskTotalBytes: total,
      omarchyBytes: length,
      bindingDigest: review.identity.bindingDigest,
      isResizable: review.plan.candidateKind != "replace",
      minimumBytes: recommendation.minimumBytes,
      maximumBytes: recommendation.maximumBytes,
      fixedMacOSBytes: review.plan.candidateKind == "free" ? host.storage.containerSizeBytes : nil,
      macOSFreeBeforeAllocationBytes: macOSFreeBeforeAllocation(
        candidateKind: review.plan.candidateKind,
        sourceIdentifier: recommendation.candidate.sourceIdentifier,
        physicalStoreIdentifier: host.storage.physicalStoreIdentifier,
        containerFreeBytes: host.storage.containerFreeBytes,
        reservedBytes: reservedBytes),
      recommendedOmarchyBytes: recommendation.candidate.recommendedInstallBytes,
      macOSVMSupport: macOSVMSupport
    )
  }

  static func macOSFreeBeforeAllocation(
    candidateKind: String, sourceIdentifier: String, physicalStoreIdentifier: String,
    containerFreeBytes: UInt64, reservedBytes: UInt64
  ) -> UInt64? {
    let counts =
      (candidateKind == "resize" && sourceIdentifier == physicalStoreIdentifier)
      || candidateKind == "free"
    return counts ? containerFreeBytes - min(containerFreeBytes, reservedBytes) : nil
  }

  static func completionDisplay(
    _ progress: InstallerExecutionProgress,
    installConf: InstallConfHandoff = .recorded,
    macOSVMRequested: Bool = false,
    macOSVMRecorded: Bool = true
  ) -> CompletionDisplay {
    completionDisplay(
      nextAction: progress.nextAction, requiredHumanSteps: progress.requiredHumanSteps,
      installConf: installConf, macOSVMRequested: macOSVMRequested,
      macOSVMRecorded: macOSVMRecorded)
  }

  static func completionDisplay(
    nextAction: InstallerNextAction,
    requiredHumanSteps: [String],
    installConf: InstallConfHandoff = .recorded,
    macOSVMRequested: Bool = false,
    macOSVMRecorded: Bool = true
  ) -> CompletionDisplay {
    let handoff: HandoffDisplay?
    let macOSVMSkipped = macOSVMRequested && !macOSVMRecorded
    let warnings = [
      PlainLanguage.installConfWarning(installConf),
      macOSVMSkipped ? PlainLanguage.macOSVMNotRecorded : nil,
    ].compactMap { $0 }
    let warning = warnings.isEmpty ? nil : warnings.joined(separator: " ")
    switch nextAction {
    case .enterRecovery:
      handoff = HandoffDisplay(
        headline: PlainLanguage.recoveryHeadline,
        steps: PlainLanguage.recoverySteps(for: requiredHumanSteps),
        warning: warning
      )
    case .attachInstallationMedia:
      handoff = HandoffDisplay(
        headline: PlainLanguage.mediaHeadline,
        steps: PlainLanguage.recoverySteps(for: requiredHumanSteps),
        warning: warning
      )
    default:
      handoff = nil
    }

    return CompletionDisplay(
      nextAction: nextAction,
      headline: nextAction == .verifyInstalledSystem
        ? PlainLanguage.doneHeadline : PlainLanguage.recoveryHeadline,
      subheadline: PlainLanguage.nextActionMessage(
        nextAction, installConf: installConf),
      verified: PlainLanguage.doneVerifiedRows,
      handoff: handoff,
      macOSVMRecorded: !macOSVMSkipped
    )
  }

  // MARK: Workspace

  private func installerWorkspace() throws
    -> (staging: URL, scratch: URL, state: URL, handoff: URL)
  {
    guard
      let applicationSupport = FileManager.default.urls(
        for: .applicationSupportDirectory,
        in: .userDomainMask
      ).first
    else {
      throw InstallerAppError.workspaceUnavailable
    }
    let base = applicationSupport.appendingPathComponent(
      buildProfile.workspaceName,
      isDirectory: true
    )
    let staging = base.appendingPathComponent("staging", isDirectory: true)
    let scratch = base.appendingPathComponent("scratch", isDirectory: true)
    let state = base.appendingPathComponent("state", isDirectory: true)
    let handoff = base.appendingPathComponent("handoff", isDirectory: true)
    try createPrivateDirectoryIfMissing(base)
    try createPrivateDirectoryIfMissing(staging)
    try createPrivateDirectoryIfMissing(scratch)
    try createPrivateDirectoryIfMissing(state)
    try createPrivateDirectoryIfMissing(handoff)
    return (staging, scratch, state, handoff)
  }

  private func createPrivateDirectoryIfMissing(_ directory: URL) throws {
    guard !FileManager.default.fileExists(atPath: directory.path) else {
      return
    }
    try FileManager.default.createDirectory(
      at: directory,
      withIntermediateDirectories: false,
      attributes: [.posixPermissions: 0o700]
    )
  }
}

/// Collects `ArtifactStagingProgress` events by role and republishes them as
/// preparing-screen rows.
private final class StagingProgressCollector: @unchecked Sendable {
  private let lock = NSLock()
  private var latest = [String: ArtifactStagingProgress]()
  private let publish: @Sendable (AssetProgressUpdate) -> Void

  init(publish: @escaping @Sendable (AssetProgressUpdate) -> Void) {
    self.publish = publish
  }

  func record(_ event: ArtifactStagingProgress) {
    let snapshot = lock.withLock { () -> [AssetProgressRow] in
      latest[event.role] = event
      return AssetProgressRow.rows(from: latest)
    }
    publish(AssetProgressUpdate(stage: .downloading, rows: snapshot))
  }

  func rows() -> [AssetProgressRow] {
    lock.withLock { AssetProgressRow.rows(from: latest) }
  }
}

/// Measures monotonic APFS shrink duration from the live execution journal so
/// `InstallationTimingHistory` records only non-shrink install seconds.
private final class LiveInstallShrinkTracker: @unchecked Sendable {
  private let lock = NSLock()
  private var model = LiveInstallJournalModel()

  func consume(_ chunk: Data) {
    let monotonicNow = Date(timeIntervalSinceReferenceDate: ProcessInfo.processInfo.systemUptime)
    lock.withLock {
      model.consume(chunk, at: monotonicNow)
    }
  }

  var totalShrinkSeconds: TimeInterval {
    lock.withLock { model.totalShrinkSeconds }
  }
}
