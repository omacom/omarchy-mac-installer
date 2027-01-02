#if os(macOS)
  import CryptoKit
  import Darwin
  import Foundation
  import RecoveryAccountCore

  /// Protocol wrapper around `AppleStubBuilder.buildStub` enabling deterministic
  /// mocked end-to-end Stage 1 orchestration tests without real disks or IPSWs.
  public protocol StubBuilding: Sendable {
    func buildStub(_ request: StubBuildRequest) async throws -> AppleStubBuildResult
  }

  extension AppleStubBuilder: StubBuilding {}

  /// Context handed to the injectable firmware input reader factory during Stage 2.
  public struct NativeFirmwareReaderInput: Sendable {
    public let storeIdentifier: String
    public let stubResult: AppleStubBuildResult
    public let fudFirmwareDirectory: URL
    public let preExtractedNeoRadioFiles: [LiveCapturedFileSource]
    public let preExtractedStubWiFiFiles: [LiveCapturedFileSource]
    public let preExtractedAudioTuningFiles: [LiveCapturedFileSource]
    public let preExtractedDisplayCalibrationFiles: [LiveCapturedFileSource]
    public let preExtractedISPANEFile: LiveCapturedFileSource?
    public let skipInstalledSystemWiFiRead: Bool
    public let scratchParentDirectory: URL
    public let onWarning: (@Sendable (String) -> Void)?

    public init(
      storeIdentifier: String,
      stubResult: AppleStubBuildResult,
      fudFirmwareDirectory: URL,
      preExtractedNeoRadioFiles: [LiveCapturedFileSource],
      preExtractedStubWiFiFiles: [LiveCapturedFileSource],
      preExtractedAudioTuningFiles: [LiveCapturedFileSource] = [],
      preExtractedDisplayCalibrationFiles: [LiveCapturedFileSource] = [],
      preExtractedISPANEFile: LiveCapturedFileSource? = nil,
      skipInstalledSystemWiFiRead: Bool,
      scratchParentDirectory: URL,
      onWarning: (@Sendable (String) -> Void)? = nil
    ) {
      self.storeIdentifier = storeIdentifier
      self.stubResult = stubResult
      self.fudFirmwareDirectory = fudFirmwareDirectory
      self.preExtractedNeoRadioFiles = preExtractedNeoRadioFiles
      self.preExtractedStubWiFiFiles = preExtractedStubWiFiFiles
      self.preExtractedAudioTuningFiles = preExtractedAudioTuningFiles
      self.preExtractedDisplayCalibrationFiles = preExtractedDisplayCalibrationFiles
      self.preExtractedISPANEFile = preExtractedISPANEFile
      self.skipInstalledSystemWiFiRead = skipInstalledSystemWiFiRead
      self.scratchParentDirectory = scratchParentDirectory
      self.onWarning = onWarning
    }
  }

  /// Injectable production dependencies for `NativeStage1InstallExecutor`.
  public struct NativeStage1ExecutorDependencies: Sendable {
    public let firmwareReader: any HostFirmwareReading
    public let topologyProbe: @Sendable () throws -> StorageTopology
    public let authorizeOwner:
      @Sendable (MachineOwnerAuthorization) throws -> SourceBootstrapOwnerRecord
    public let readPrebootAdminUsers: @Sendable () -> [String]?
    public let deriveRecoveryBootstrap: @Sendable (String, String) throws -> RecoverySourceBootstrap
    public let partitionCommandRunner: any TargetPartitionCommandRunning
    public let livePartitionVerifier: any LivePartitionIdentityVerifying
    public let stubBuilderFactory: @Sendable () -> any StubBuilding
    public let prepareNeo25G83Radio:
      @Sendable (_ scratchParent: URL, _ radioRequired: Bool) async throws
        -> PreparedNeo25G83RadioResult
    public let prepareNeo26B123Radio:
      @Sendable (_ scratchParent: URL, _ radioRequired: Bool) async throws
        -> PreparedNeo25G83RadioResult
    public let prepareStubWiFi:
      @Sendable (_ source: URL, _ machine: String, _ board: String?, _ scratchParent: URL)
        async throws -> NativeSystemWiFiFirmware.ExtractedBoardWiFi?
    public let prepareAudioTuning:
      @Sendable (_ scratchParent: URL) async throws
        -> NativeAudioTuningInputs.PreparedAudioTuning
    public let prepareDisplayCalibration:
      @Sendable (_ stubSource: URL, _ machine: String, _ scratchParent: URL) async throws
        -> NativeDisplayCalibrationInputs.PreparedDisplayCalibration
    public let prepareISPANE:
      @Sendable (_ stubSource: URL, _ machine: String, _ scratchParent: URL) async throws
        -> NativeISPANEInputs.PreparedISPANE
    public let firmwareInputReaderFactory:
      @Sendable (NativeFirmwareReaderInput) -> any LiveFirmwareInputReading
    public let offlineFirmwareParser: any OfflineFirmwareParsing
    public let rawDeviceOpener: any RawPartitionDeviceOpening
    public let stage3DiskInspector: any Stage3DiskInspecting
    public let rawPrefixReader: any RawPartitionPrefixReading
    public let payloadRecoverySigningRequirementResolver: @Sendable (URL) throws -> String
    public let recoverySignatureVerifier: any BundleCodeSigningVerifying
    public let recoveryStagingVerifierFactory:
      @Sendable (_ username: String, _ requirement: String) -> any LiveRecoveryStagingVerifying
    let prepareHelperRecoveryTemplate:
      @Sendable (ImportedEngineHandoffPackage) throws -> PreparedNativeRecoveryTemplate
    public let startupDiskBlesser: any StartupDiskBlessing
    public let stagingFreeBytesProvider: @Sendable (URL) -> UInt64?
    public let ipswPinVerifier:
      @Sendable (
        _ url: URL, _ version: String, _ pin: FirmwarePin, _ host: StubHostIdentity,
        _ stagingDirectory: URL
      ) throws -> Void
    public let expectedOwner: uid_t
    public let fullReadback: Bool
    let fsyncFile: @Sendable (Int32) -> Int32
    let rollbackFsyncDirectory: @Sendable (Int32) -> Int32

    public init(
      firmwareReader: any HostFirmwareReading = IOKitHostFirmwareReader(),
      topologyProbe: @escaping @Sendable () throws -> StorageTopology = {
        try StorageTopologyProbe().probe()
      },
      authorizeOwner: (
        @Sendable (MachineOwnerAuthorization) throws -> SourceBootstrapOwnerRecord
      )? =
        nil,
      readPrebootAdminUsers: (@Sendable () -> [String]?)? = nil,
      deriveRecoveryBootstrap: (@Sendable (String, String) throws -> RecoverySourceBootstrap)? =
        nil,
      partitionCommandRunner: any TargetPartitionCommandRunning =
        LiveTargetPartitionCommandRunner(),
      livePartitionVerifier: any LivePartitionIdentityVerifying =
        LiveDiskutilPartitionIdentityVerifier(),
      stubBuilderFactory: @escaping @Sendable () -> any StubBuilding = {
        AppleStubBuilder(imageDecryptor: InProcessRestoreImageDecryptor())
      },
      prepareNeo25G83Radio:
        (
          @Sendable (_ scratchParent: URL, _ radioRequired: Bool) async throws
            -> PreparedNeo25G83RadioResult
        )? = nil,
      prepareNeo26B123Radio:
        (
          @Sendable (_ scratchParent: URL, _ radioRequired: Bool) async throws
            -> PreparedNeo25G83RadioResult
        )? = nil,
      prepareStubWiFi:
        (
          @Sendable (_ source: URL, _ machine: String, _ board: String?, _ scratchParent: URL)
            async throws -> NativeSystemWiFiFirmware.ExtractedBoardWiFi?
        )? = nil,
      prepareAudioTuning:
        (
          @Sendable (_ scratchParent: URL) async throws
            -> NativeAudioTuningInputs.PreparedAudioTuning
        )? = nil,
      prepareDisplayCalibration:
        (
          @Sendable (_ stubSource: URL, _ machine: String, _ scratchParent: URL) async throws
            -> NativeDisplayCalibrationInputs.PreparedDisplayCalibration
        )? = nil,
      prepareISPANE:
        (
          @Sendable (_ stubSource: URL, _ machine: String, _ scratchParent: URL) async throws
            -> NativeISPANEInputs.PreparedISPANE
        )? = nil,
      firmwareInputReaderFactory:
        (@Sendable (NativeFirmwareReaderInput) -> any LiveFirmwareInputReading)? = nil,
      offlineFirmwareParser: (any OfflineFirmwareParsing)? = nil,
      rawDeviceOpener: any RawPartitionDeviceOpening = POSIXRawPartitionDeviceOpener(),
      stage3DiskInspector: any Stage3DiskInspecting = LiveStage3DiskInspector(),
      rawPrefixReader: any RawPartitionPrefixReading = LiveRawPartitionPrefixReader(),
      payloadRecoverySigningRequirementResolver: (@Sendable (URL) throws -> String)? = nil,
      recoverySignatureVerifier: any BundleCodeSigningVerifying = LiveCodesignBundleVerifier(),
      recoveryStagingVerifierFactory:
        (
          @Sendable (_ username: String, _ requirement: String) -> any LiveRecoveryStagingVerifying
        )? =
        nil,
      startupDiskBlesser: any StartupDiskBlessing = LiveStartupDiskBlesser(),
      stagingFreeBytesProvider: @escaping @Sendable (URL) -> UInt64? =
        NativeStubStagingRequirement.availableFreeBytes(at:),
      ipswPinVerifier:
        @escaping @Sendable (
          _ url: URL, _ version: String, _ pin: FirmwarePin, _ host: StubHostIdentity,
          _ stagingDirectory: URL
        ) throws -> Void = NativeStage1ExecutorDependencies.liveVerifyPinnedIPSW,
      expectedOwner: uid_t = geteuid(),
      fullReadback: Bool = ProcessInfo.processInfo.environment["OMARCHY_FULL_READBACK"] == "1"
    ) {
      self.init(
        firmwareReader: firmwareReader,
        topologyProbe: topologyProbe,
        authorizeOwner: authorizeOwner,
        readPrebootAdminUsers: readPrebootAdminUsers,
        deriveRecoveryBootstrap: deriveRecoveryBootstrap,
        partitionCommandRunner: partitionCommandRunner,
        livePartitionVerifier: livePartitionVerifier,
        stubBuilderFactory: stubBuilderFactory,
        prepareNeo25G83Radio: prepareNeo25G83Radio,
        prepareNeo26B123Radio: prepareNeo26B123Radio,
        prepareStubWiFi: prepareStubWiFi,
        prepareAudioTuning: prepareAudioTuning,
        prepareDisplayCalibration: prepareDisplayCalibration,
        prepareISPANE: prepareISPANE,
        firmwareInputReaderFactory: firmwareInputReaderFactory,
        offlineFirmwareParser: offlineFirmwareParser,
        rawDeviceOpener: rawDeviceOpener,
        stage3DiskInspector: stage3DiskInspector,
        rawPrefixReader: rawPrefixReader,
        payloadRecoverySigningRequirementResolver: payloadRecoverySigningRequirementResolver,
        recoverySignatureVerifier: recoverySignatureVerifier,
        recoveryStagingVerifierFactory: recoveryStagingVerifierFactory,
        prepareHelperRecoveryTemplate: nil,
        startupDiskBlesser: startupDiskBlesser,
        stagingFreeBytesProvider: stagingFreeBytesProvider,
        ipswPinVerifier: ipswPinVerifier,
        expectedOwner: expectedOwner,
        fullReadback: fullReadback
      )
    }

    init(
      firmwareReader: any HostFirmwareReading = IOKitHostFirmwareReader(),
      topologyProbe: @escaping @Sendable () throws -> StorageTopology = {
        try StorageTopologyProbe().probe()
      },
      authorizeOwner: (
        @Sendable (MachineOwnerAuthorization) throws -> SourceBootstrapOwnerRecord
      )? =
        nil,
      readPrebootAdminUsers: (@Sendable () -> [String]?)? = nil,
      deriveRecoveryBootstrap: (@Sendable (String, String) throws -> RecoverySourceBootstrap)? =
        nil,
      partitionCommandRunner: any TargetPartitionCommandRunning =
        LiveTargetPartitionCommandRunner(),
      livePartitionVerifier: any LivePartitionIdentityVerifying =
        LiveDiskutilPartitionIdentityVerifier(),
      stubBuilderFactory: @escaping @Sendable () -> any StubBuilding = {
        AppleStubBuilder(imageDecryptor: InProcessRestoreImageDecryptor())
      },
      prepareNeo25G83Radio:
        (
          @Sendable (_ scratchParent: URL, _ radioRequired: Bool) async throws
            -> PreparedNeo25G83RadioResult
        )? = nil,
      prepareNeo26B123Radio:
        (
          @Sendable (_ scratchParent: URL, _ radioRequired: Bool) async throws
            -> PreparedNeo25G83RadioResult
        )? = nil,
      prepareStubWiFi:
        (
          @Sendable (_ source: URL, _ machine: String, _ board: String?, _ scratchParent: URL)
            async throws -> NativeSystemWiFiFirmware.ExtractedBoardWiFi?
        )? = nil,
      prepareAudioTuning:
        (
          @Sendable (_ scratchParent: URL) async throws
            -> NativeAudioTuningInputs.PreparedAudioTuning
        )? = nil,
      prepareDisplayCalibration:
        (
          @Sendable (_ stubSource: URL, _ machine: String, _ scratchParent: URL) async throws
            -> NativeDisplayCalibrationInputs.PreparedDisplayCalibration
        )? = nil,
      prepareISPANE:
        (
          @Sendable (_ stubSource: URL, _ machine: String, _ scratchParent: URL) async throws
            -> NativeISPANEInputs.PreparedISPANE
        )? = nil,
      firmwareInputReaderFactory:
        (@Sendable (NativeFirmwareReaderInput) -> any LiveFirmwareInputReading)? = nil,
      offlineFirmwareParser: (any OfflineFirmwareParsing)? = nil,
      rawDeviceOpener: any RawPartitionDeviceOpening = POSIXRawPartitionDeviceOpener(),
      stage3DiskInspector: any Stage3DiskInspecting = LiveStage3DiskInspector(),
      rawPrefixReader: any RawPartitionPrefixReading = LiveRawPartitionPrefixReader(),
      payloadRecoverySigningRequirementResolver: (@Sendable (URL) throws -> String)? = nil,
      recoverySignatureVerifier: any BundleCodeSigningVerifying = LiveCodesignBundleVerifier(),
      recoveryStagingVerifierFactory:
        (
          @Sendable (_ username: String, _ requirement: String) -> any LiveRecoveryStagingVerifying
        )? =
        nil,
      prepareHelperRecoveryTemplate:
        (@Sendable (ImportedEngineHandoffPackage) throws -> PreparedNativeRecoveryTemplate)?,
      startupDiskBlesser: any StartupDiskBlessing = LiveStartupDiskBlesser(),
      stagingFreeBytesProvider: @escaping @Sendable (URL) -> UInt64? =
        NativeStubStagingRequirement.availableFreeBytes(at:),
      ipswPinVerifier:
        @escaping @Sendable (
          _ url: URL, _ version: String, _ pin: FirmwarePin, _ host: StubHostIdentity,
          _ stagingDirectory: URL
        ) throws -> Void = NativeStage1ExecutorDependencies.liveVerifyPinnedIPSW,
      expectedOwner: uid_t = geteuid(),
      fullReadback: Bool = ProcessInfo.processInfo.environment["OMARCHY_FULL_READBACK"] == "1",
      fsyncFile: @escaping @Sendable (Int32) -> Int32 = { Darwin.fsync($0) },
      rollbackFsyncDirectory: @escaping @Sendable (Int32) -> Int32 = { Darwin.fsync($0) }
    ) {
      self.firmwareReader = firmwareReader
      self.topologyProbe = topologyProbe
      self.authorizeOwner =
        authorizeOwner ?? Self.liveAuthorizeOwner
      self.readPrebootAdminUsers =
        readPrebootAdminUsers ?? Self.liveReadPrebootAdminUsers
      let resolvedDeriveBootstrap =
        deriveRecoveryBootstrap
        ?? { username, targetGroupUUID in
          try HelperLiveRecoveryStagingVerifier.deriveLiveSourceBootstrap(
            username: username,
            targetGroupUUID: targetGroupUUID
          )
        }
      self.deriveRecoveryBootstrap = resolvedDeriveBootstrap
      self.partitionCommandRunner = partitionCommandRunner
      self.livePartitionVerifier = livePartitionVerifier
      self.stubBuilderFactory = stubBuilderFactory
      self.prepareNeo25G83Radio =
        prepareNeo25G83Radio
        ?? { scratchParent, radioRequired in
          try await LiveHostFirmwareInputReader.prepareNeo25G83RadioInputs(
            scratchParent: scratchParent,
            radioRequired: radioRequired
          )
        }
      self.prepareNeo26B123Radio =
        prepareNeo26B123Radio
        ?? { scratchParent, radioRequired in
          try await LiveHostFirmwareInputReader.prepareNeo26B123RadioInputs(
            scratchParent: scratchParent,
            radioRequired: radioRequired
          )
        }
      self.prepareStubWiFi =
        prepareStubWiFi
        ?? { source, machine, board, scratchParent in
          try await NativeSystemWiFiFirmware.extractBoardWiFi(
            source: source,
            machine: machine,
            board: board,
            scratchParent: scratchParent
          )
        }
      self.prepareAudioTuning =
        prepareAudioTuning
        ?? { scratchParent in
          try await NativeAudioTuningInputs.prepareLive(scratchParent: scratchParent)
        }
      self.prepareDisplayCalibration =
        prepareDisplayCalibration
        ?? { stubSource, machine, scratchParent in
          try await NativeDisplayCalibrationInputs.prepareLive(
            stubSource: stubSource,
            machine: machine,
            scratchParent: scratchParent
          )
        }
      self.prepareISPANE =
        prepareISPANE
        ?? { stubSource, machine, scratchParent in
          try await NativeISPANEInputs.prepareLive(
            stubSource: stubSource,
            machine: machine,
            scratchParent: scratchParent
          )
        }
      self.firmwareInputReaderFactory =
        firmwareInputReaderFactory
        ?? { input in
          LiveHostFirmwareInputReader(
            storeIdentifier: input.storeIdentifier,
            recoveryBaseSystemURL: input.stubResult.recoveryBaseSystemURL,
            fudFirmwareDirectory: input.fudFirmwareDirectory,
            kernelcacheURL: input.stubResult.kernelcacheURL,
            preExtractedNeoRadioFiles: input.preExtractedNeoRadioFiles,
            preExtractedStubWiFiFiles: input.preExtractedStubWiFiFiles,
            preExtractedAudioTuningFiles: input.preExtractedAudioTuningFiles,
            preExtractedDisplayCalibrationFiles: input.preExtractedDisplayCalibrationFiles,
            preExtractedISPANEFile: input.preExtractedISPANEFile,
            restoreBundleURL: input.stubResult.restoreBundleURL,
            selectedIdentity: input.stubResult.selectedIdentity,
            onWarning: input.onWarning,
            skipInstalledSystemWiFiRead: input.skipInstalledSystemWiFiRead,
            scratchParentDirectory: input.scratchParentDirectory
          )
        }
      self.offlineFirmwareParser =
        offlineFirmwareParser ?? SwiftOfflineFirmwareParserAdapter(expectedOwner: expectedOwner)
      self.rawDeviceOpener = rawDeviceOpener
      self.stage3DiskInspector = stage3DiskInspector
      self.rawPrefixReader = rawPrefixReader
      self.payloadRecoverySigningRequirementResolver =
        payloadRecoverySigningRequirementResolver
        ?? { try LiveCodesignBundleVerifier.resolvePayloadRecoveryRequirement(at: $0) }
      self.recoverySignatureVerifier = recoverySignatureVerifier
      self.recoveryStagingVerifierFactory =
        recoveryStagingVerifierFactory
        ?? { username, requirement in
          HelperLiveRecoveryStagingVerifier(
            hostReader: firmwareReader,
            expectedSigningRequirementProvider: { requirement },
            sourceBootstrapDeriver: { target in
              try resolvedDeriveBootstrap(username, target.groupUUID)
            },
            expectedJournalOwner: expectedOwner
          )
        }
      self.prepareHelperRecoveryTemplate =
        prepareHelperRecoveryTemplate ?? { try NativeRecoveryTemplate.prepare(package: $0) }
      self.startupDiskBlesser = startupDiskBlesser
      self.stagingFreeBytesProvider = stagingFreeBytesProvider
      self.ipswPinVerifier = ipswPinVerifier
      self.expectedOwner = expectedOwner
      self.fullReadback = fullReadback
      self.fsyncFile = fsyncFile
      self.rollbackFsyncDirectory = rollbackFsyncDirectory
    }

    public static func liveVerifyPinnedIPSW(
      url: URL,
      version: String,
      pin: FirmwarePin,
      host: StubHostIdentity,
      stagingDirectory: URL
    ) throws {
      let source = StubIPSWSource.remoteHTTPS(version: version, url: url)
      let archive = try LiveStubIPSWFetcher().openArchive(
        source: source,
        stagingDirectory: stagingDirectory,
        expectedPin: pin
      )
      _ = try AppleStubBuilder.selectBuildIdentity(
        from: archive,
        host: host,
        expectedPin: pin
      )
    }

    private static func liveAuthorizeOwner(
      _ authorization: MachineOwnerAuthorization
    ) throws -> SourceBootstrapOwnerRecord {
      let receipt: OwnerAuthorizationReceipt
      do {
        receipt = try OwnerIdentityAuthorizer().authorize(
          authorization,
          for: .liveInstallExecution(targetGroupUUID: nil)
        )
      } catch is CancellationError {
        throw CancellationError()
      } catch OwnerIdentityError.credentialsRejected {
        throw ClosedEngineHelperError.invalidMachineOwnerCredentials
      }
      guard let record = receipt.bootstrapRecord else {
        throw OwnerIdentityError.invalidBootstrapRecord
      }
      return record
    }

    /// Parses Preboot `AdminUserRecoveryInfo.plist` using the canonical
    /// `APFSVolumeOwnershipResolver.parsePrebootAdmins` parser (where macOS
    /// stores account short names as top-level dictionary keys, NOT nested
    /// `ShortName` properties).
    static func parsePrebootAdminUsernames(plistData: Data) -> [String]? {
      guard
        let admins = try? APFSVolumeOwnershipResolver.parsePrebootAdmins(
          adminUserRecoveryInfoPlist: plistData
        ),
        !admins.isEmpty
      else {
        return nil
      }
      return admins.keys.sorted()
    }

    private static func liveReadPrebootAdminUsers() -> [String]? {
      let reader = LiveSourceOwnerBootstrapReader()
      guard let context = try? reader.resolveLiveSourceContext(targetGroupUUID: nil),
        let sourceGroupUUID = UUID(uuidString: context.sourceGroupUUID),
        let plistData = try? reader.readPrebootAdminRecoveryInfoPlist(
          prebootMountPath: context.sourcePrebootMountPath,
          sourceGroupUUID: sourceGroupUUID
        )
      else {
        return nil
      }
      return parsePrebootAdminUsernames(plistData: plistData)
    }
  }

  /// Pure-Swift Stage 1 execution engine replacing `PinnedAsahiEngineExecutor`
  /// inside `OmarchyAppleInstallerHelper` for live `free`/`resize` installs
  /// and Recovery authorization retries (zero Python subprocesses, zero
  /// engine-archive extraction to disk).
  ///
  /// Delegates `replace` and `repair-installed-system` candidates cleanly to
  /// `fallbackExecutor` (`PinnedAsahiEngineExecutor`).
  public final class NativeStage1InstallExecutor: ImportedEngineHandoffExecuting,
    @unchecked Sendable
  {
    private enum PreflightRecoveryTemplate {
      case payload(
        ExtractedPayloadRecoveryTemplate,
        requirement: String,
        supportedBootModes: Set<RecoveryBootMode>
      )
      case helper(
        PreparedNativeRecoveryTemplate,
        supportedBootModes: Set<RecoveryBootMode>
      )

      var appURL: URL {
        switch self {
        case .payload(let extracted, _, _): return extracted.appURL
        case .helper(let prepared, _): return prepared.app
        }
      }

      var manifestURL: URL {
        switch self {
        case .payload(let extracted, _, _): return extracted.manifestURL
        case .helper(let prepared, _): return prepared.manifest
        }
      }

      var requirement: String {
        switch self {
        case .payload(_, let req, _): return req
        case .helper(let prepared, _): return prepared.requirement
        }
      }

      var supportedBootModes: Set<RecoveryBootMode> {
        switch self {
        case .payload(_, _, let modes): return modes
        case .helper(_, let modes): return modes
        }
      }

      var supportsStandardMachO: Bool {
        supportedBootModes.contains(.standard)
      }

      func remove() {
        switch self {
        case .payload(let extracted, _, _): extracted.remove()
        case .helper(let prepared, _): prepared.remove()
        }
      }
    }

    private struct PreflightResult {
      let selectedIPSW: FirmwareIPSWEntry
      let selectedIPSWURL: URL
      let stubSizeBytes: UInt64
      let strategy: Stage1BootStrategy
      let swiftESPLayout: [String: String]
      let iconBytes: Data
      let recoveryTemplate: PreflightRecoveryTemplate
    }

    private let fallbackExecutor: any ImportedEngineHandoffExecuting
    private let dependencies: NativeStage1ExecutorDependencies

    public init(
      fallbackExecutor: any ImportedEngineHandoffExecuting,
      dependencies: NativeStage1ExecutorDependencies = NativeStage1ExecutorDependencies()
    ) {
      self.fallbackExecutor = fallbackExecutor
      self.dependencies = dependencies
    }

    public func execute(
      _ package: ImportedEngineHandoffPackage,
      authorization: MachineOwnerAuthorization,
      operation: EngineHandoffOperation
    ) async throws -> Data {
      let (request, identity) = try loadControlDocuments(for: package)

      // Delegate replace and repair-installed-system operations to the pinned
      // fallback executor without altering their contracts.
      if shouldDelegateToFallback(package: package, request: request) {
        return try await fallbackExecutor.execute(
          package,
          authorization: authorization,
          operation: operation
        )
      }

      guard request.operation == "install",
        request.candidateKind == "free" || request.candidateKind == "resize"
      else {
        throw PinnedAsahiEngineExecutionError.engineFailed(
          EngineFailureReport(
            notice: EngineFailureNotice(
              reason: .planIntegrity,
              exitStatus: 1,
              diskUnchanged: false,
              summary: "unsupported execution request operation or candidate kind"
            ),
            redactedStandardErrorTail: "unsupported execution request"
          )
        )
      }

      let workingDirectory = package.packageURL.deletingLastPathComponent()
      let journal: NativeStage1ExecutionJournal
      do {
        journal = try NativeStage1ExecutionJournal(
          workingDirectory: workingDirectory,
          bindingDigest: package.bindingDigest,
          expectedOwner: dependencies.expectedOwner
        )
      } catch {
        throw buildFailureError(
          error: error,
          journal: nil,
          authorization: authorization,
          request: request,
          rollbackOutcome: nil
        )
      }

      var lastRollbackOutcome: JournalRollbackOutcome?
      do {
        return try await executeNative(
          package: package,
          request: request,
          identity: identity,
          authorization: authorization,
          operation: operation,
          workingDirectory: workingDirectory,
          journal: journal,
          lastRollbackOutcome: &lastRollbackOutcome
        )
      } catch is CancellationError {
        throw CancellationError()
      } catch OwnerIdentityError.credentialsRejected {
        throw ClosedEngineHelperError.invalidMachineOwnerCredentials
      } catch let helperError as ClosedEngineHelperError {
        throw helperError
      } catch let pinnedError as PinnedAsahiEngineExecutionError {
        throw pinnedError
      } catch {
        // Broad 8-record Recovery authorization retry classification matching
        // `PinnedAsahiEngineExecutor.swift:339-358, 453-482`.
        if journal.isRecoveryAuthorizationRetryEligible(
          planDigest: request.planDigest,
          deviceIdentifier: request.deviceIdentifier,
          storeIdentifier: request.storeIdentifier
        ) {
          throw PinnedAsahiEngineExecutionError.recoveryAuthorizationFailed
        }
        throw buildFailureError(
          error: error,
          journal: journal,
          authorization: authorization,
          request: request,
          rollbackOutcome: lastRollbackOutcome
        )
      }
    }

    // MARK: - Dispatch Predicate

    func shouldDelegateToFallback(
      package: ImportedEngineHandoffPackage,
      request: HelperExecutionRequest
    ) -> Bool {
      package.repairManifestURL != nil
        || request.operation == "repair-installed-system"
        || request.candidateKind == "replace"
        || request.candidateKind == "repair"
    }

    // MARK: - Core 0..10 State Machine

    private func executeNative(
      package: ImportedEngineHandoffPackage,
      request: HelperExecutionRequest,
      identity: HelperExecutionIdentity,
      authorization: MachineOwnerAuthorization,
      operation: EngineHandoffOperation,
      workingDirectory: URL,
      journal: NativeStage1ExecutionJournal,
      lastRollbackOutcome: inout JournalRollbackOutcome?
    ) async throws -> Data {
      guard request.planDigest == package.planDigest,
        identity.planDigest == package.planDigest,
        identity.bindingDigest == package.bindingDigest,
        request.deviceIdentifier == package.deviceIdentifier,
        request.storeIdentifier == package.storeIdentifier
      else {
        throw NativeStage1JournalError.planIntegrity("helper environment binding mismatch")
      }

      // Authorize machine-owner credentials up front (propagating
      // `ClosedEngineHelperError.invalidMachineOwnerCredentials` on failure).
      let ownerBootstrapRecord = try dependencies.authorizeOwner(authorization)

      let state = try journal.classifyResumeState()

      // Record 10: completed awaiting_recovery.
      if state == .completedAwaitingRecovery {
        if operation == .retryRecoveryAuthorization {
          throw NativeStage1JournalError.retryNotEligible(
            "Recovery authorization is already complete")
        }
        try verifyCompletedJournal(journal, expectedPlanDigest: request.planDigest)
        return try journal.readTranscriptData()
      }

      // Record 9: recovery-handoff-prepared without completion.
      if state == .recoveryHandoffPrepared {
        if operation == .retryRecoveryAuthorization {
          throw NativeStage1JournalError.retryNotEligible(
            "Recovery authorization checkpoint is already committed")
        }
        try verifyCompletedCheckpoints(journal, expectedPlanDigest: request.planDigest)
        try journal.appendCompletion(planDigest: request.planDigest, outcome: "awaiting_recovery")
        return try journal.readTranscriptData()
      }

      // Record 4 or 6: uncheckpointed mutation intent (fail closed).
      if state == .ambiguousAPFSPreparation {
        throw NativeStage1JournalError.ambiguousMutationState(
          "apfs_preparation_started has no completion checkpoint")
      }
      if state == .ambiguousStubAndESP {
        throw NativeStage1JournalError.ambiguousMutationState(
          "stub_and_esp_started has no completion checkpoint")
      }

      // Explicit retry requires exact record 8 state (`recovery_handoff_started`).
      if operation == .retryRecoveryAuthorization && state != .recoveryHandoffStarted {
        throw NativeStage1JournalError.retryNotEligible(
          "Recovery retry requires completed stage-one installation")
      }

      let fullMetadata = try loadFullOSMetadata(from: package)
      let payloadZIP = try openPayloadZIP(from: package)
      let hostFirmware = try dependencies.firmwareReader.read()
      let deviceIdentifier = try hostFirmware.normalizedDeviceIdentifier()
      guard deviceIdentifier == request.deviceIdentifier else {
        throw NativeStage1JournalError.planIntegrity("request identity mismatch")
      }

      // Records 7 & 8: committed Stage 3 resume or explicit Recovery retry.
      if state == .stubAndESPInstalled || state == .recoveryHandoffStarted {
        guard journal.plan?.planDigest == request.planDigest else {
          throw NativeStage1JournalError.planIntegrity("journal plan does not match admitted plan")
        }
        let topology = try dependencies.topologyProbe()
        guard topology.diskIdentifier == request.storeIdentifier else {
          throw NativeStage1JournalError.preparedResumeMismatch(
            "system store changed during resume")
        }
        guard topology.partitions.count <= 32 else {
          throw NativeStage1LiveAdapterError.reconstructionFailed(
            "physical partition count exceeds 32")
        }

        let apfsEvidenceData = try journal.readVerifiedEvidence(for: "apfs-target-prepared")
        let installedEvidenceData = try journal.readVerifiedEvidence(for: "stub-and-esp-installed")
        let apfsEvidence = try APFSTargetPreparedEvidence.decodeStrict(from: apfsEvidenceData)
        let installedEvidence = try StubAndESPInstalledEvidence.decodeStrict(
          from: installedEvidenceData)
        guard apfsEvidence.planDigest == request.planDigest,
          installedEvidence.planDigest == request.planDigest
        else {
          throw NativeStage1JournalError.preparedResumeMismatch(
            "checkpoint evidence plan_digest mismatch")
        }

        let catalog = effectiveFirmwareCatalog(profile: package.resolvedHardwareProfile)
        let selectedIPSW = try selectResumeIPSW(
          catalog: catalog,
          host: hostFirmware,
          supportedFirmware: fullMetadata.supportedFirmware,
          preparedStubSizeBytes: apfsEvidence.sizeBytes
        ).ipsw
        let hasNativeRecovery =
          fullMetadata.usesNativeRecoveryPayload || package.recoveryTemplateURL != nil
        let resumeSupportedBootModes = try resolveResumeTemplateSupportedBootModes(
          package: package,
          fullMetadata: fullMetadata,
          payloadZIP: payloadZIP
        )
        let strategy = try Stage1BootObjectBuilder.resolveStrategy(
          deviceClass: hostFirmware.deviceClass,
          chipID: UInt64(hostFirmware.chipID),
          osFirmware: selectedIPSW.version,
          espMembers: payloadZIP.nonDirectoryESPMembers,
          commonStage1Policy: fullMetadata.auroraStage1,
          nativeRecoveryGUI: hasNativeRecovery,
          allowStandardMachO: resumeSupportedBootModes.contains(.standard)
        )
        if hasNativeRecovery && !resumeSupportedBootModes.contains(strategy.bootMode) {
          throw BootAndRecoveryStagingError.unsupportedBootStrategy(
            "Recovery template does not declare support for boot mode \(strategy.bootMode.rawValue)"
          )
        }
        let legacyFallbackStrategy: Stage1BootStrategy?
        if case .standardMachO = strategy,
          let candidate = try? Stage1BootObjectBuilder.resolveStrategy(
            deviceClass: hostFirmware.deviceClass,
            chipID: UInt64(hostFirmware.chipID),
            osFirmware: selectedIPSW.version,
            espMembers: payloadZIP.nonDirectoryESPMembers,
            commonStage1Policy: fullMetadata.auroraStage1,
            nativeRecoveryGUI: hasNativeRecovery,
            allowStandardMachO: false
          ),
          !hasNativeRecovery || resumeSupportedBootModes.contains(candidate.bootMode)
        {
          legacyFallbackStrategy = candidate
        } else {
          legacyFallbackStrategy = nil
        }

        let reconstructor = InstalledStubReconstructor(
          inspector: dependencies.stage3DiskInspector,
          rawPrefixReader: dependencies.rawPrefixReader,
          performanceRecorder: { phase, seconds, outcome, extra in
            journal.recordPerformance(
              phase: phase, seconds: seconds, outcome: outcome, extraFields: extra)
          }
        )
        let blessStart = Date()
        var blessSucceeded = false
        let blessSeconds: TimeInterval
        do {
          blessSeconds = try reconstructor.withReconstructedStage3Target(
            storeIdentifier: request.storeIdentifier,
            planOffsetBytes: request.offsetBytes,
            planLengthBytes: request.lengthBytes,
            apfsEvidence: apfsEvidence,
            installedEvidence: installedEvidence,
            payloadZIP: payloadZIP,
            deviceClass: hostFirmware.deviceClass,
            osFirmware: selectedIPSW.version,
            strategy: strategy,
            fallbackStrategy: legacyFallbackStrategy,
            pendingSystemMountRestoreURL: journal.systemMountRestoreURL,
            expectedOwner: dependencies.expectedOwner,
            fsyncFile: dependencies.fsyncFile
          ) { target in
            if hasNativeRecovery {
              let configURL = try RecoveryInstallData.configuration(
                system: target.systemMountURL,
                appName: InstallerProductIdentity.recoveryAppBundleName
              )
              let configData = try AtomicProtectedFileWriter.readRegularFile(
                at: configURL,
                maximumBytes: 65_536
              )
              guard
                let configObject = try JSONSerialization.jsonObject(with: configData)
                  as? [String: Any],
                let rawMode = configObject["bootMode"] as? String,
                let stagedBootMode = RecoveryBootMode(rawValue: rawMode),
                resumeSupportedBootModes.contains(stagedBootMode)
              else {
                throw BootAndRecoveryStagingError.unsupportedBootStrategy(
                  "staged Recovery configuration boot mode is not supported by the Recovery template"
                )
              }
            }
            if state == .stubAndESPInstalled {
              try journal.appendEvent(
                planDigest: request.planDigest, name: "recovery_handoff_started")
            }
            let elapsed = try performStage3Bless(
              target: target,
              authorization: authorization,
              journal: journal
            )
            blessSucceeded = true
            return elapsed
          }
        } catch {
          if blessSucceeded {
            journal.recordPerformance(
              phase: "prepare_recovery_handoff",
              seconds: Date().timeIntervalSince(blessStart),
              outcome: "failed"
            )
          }
          throw error
        }
        // Only publish checkpoint 9 (`recovery-handoff-prepared`) AFTER the
        // scoped System volume mount restoration has succeeded and been verified,
        // so a transient unmount/remount failure leaves the journal at 8 records
        // and keeps `.retryRecoveryAuthorization` available!
        try commitStage3RecoveryHandoffCheckpoint(
          planDigest: request.planDigest,
          elapsedSeconds: blessSeconds,
          journal: journal
        )
        try journal.appendCompletion(planDigest: request.planDigest, outcome: "awaiting_recovery")
        return try journal.readTranscriptData()
      }

      // Per-run private 0700 scratch directory for preflight Recovery audit,
      // stub staging, FUD extraction, and firmware acquisition/parsing.
      let runScratch = workingDirectory.appendingPathComponent(
        ".native-stage1-\(UUID().uuidString.lowercased())",
        isDirectory: true
      )
      guard Darwin.mkdir(runScratch.path, 0o700) == 0 else {
        throw NativeStage1JournalError.ioFailed(operation: "mkdir(runScratch)", errno: errno)
      }
      defer { try? FileManager.default.removeItem(at: runScratch) }

      // Record 5: committed resume after APFS target creation (skip fresh
      // free-space/resize admission!).
      if state == .apfsTargetPrepared {
        guard journal.plan?.planDigest == request.planDigest,
          let recordedInspection = journal.inspection,
          let recordedInventory = journal.inventory
        else {
          throw NativeStage1JournalError.planIntegrity("journal plan does not match admitted plan")
        }
        let planner = NativeInstallPlanner(signedHardwareProfile: package.resolvedHardwareProfile)
        _ = try admitFreshPlan(
          planner: planner,
          inspection: recordedInspection,
          inventory: recordedInventory,
          request: request,
          identity: identity
        )
        let liveTopology = try dependencies.topologyProbe()
        guard liveTopology.diskIdentifier == recordedInventory.systemStoreIdentifier else {
          throw NativeStage1JournalError.preparedResumeMismatch(
            "system store changed during resume")
        }
        guard liveTopology.partitions.count + 3 <= 32 else {
          throw NativeStage1LiveAdapterError.reconstructionFailed(
            "projected physical partition count exceeds 32")
        }
        let apfsEvidenceData = try journal.readVerifiedEvidence(for: "apfs-target-prepared")
        let apfsEvidence = try APFSTargetPreparedEvidence.decodeStrict(from: apfsEvidenceData)
        guard apfsEvidence.planDigest == request.planDigest,
          let liveStubPart = liveTopology.partitions.first(where: {
            $0.identifier == apfsEvidence.partitionIdentifier
          }),
          liveStubPart.contentType == "Apple_APFS",
          liveStubPart.offsetBytes == apfsEvidence.offsetBytes,
          liveStubPart.sizeBytes == apfsEvidence.sizeBytes,
          liveStubPart.uuid.lowercased() == apfsEvidence.uuid.lowercased()
        else {
          throw NativeStage1JournalError.preparedResumeMismatch(
            "prepared resume target does not match checkpoint")
        }

        // Committed-resume non-geometry preflight (validating device
        // qualification, IPSW eligibility, boardID, full-OS package, Stage 1,
        // and Recovery template without repeating free-space candidate search).
        let preflight = try runStage0Preflight(
          package: package,
          hostFirmware: hostFirmware,
          fullMetadata: fullMetadata,
          payloadZIP: payloadZIP,
          scratchDirectory: runScratch,
          journal: journal,
          requireDeviceAndFirmwareChecks: true,
          preparedStubSizeBytes: apfsEvidence.sizeBytes
        )
        defer { preflight.recoveryTemplate.remove() }

        let targetPlan = try buildTargetPartitionPlan(
          request: request,
          recordedInventory: recordedInventory,
          stubSizeBytes: preflight.stubSizeBytes,
          fullMetadata: fullMetadata
        )
        let preparedStub = PreparedStubTarget(
          planDigest: request.planDigest,
          partition: liveStubPart,
          targetEvidenceJSON: apfsEvidenceData
        )
        let stage3Target = try await runStage2StubAndESP(
          package: package,
          request: request,
          hostFirmware: hostFirmware,
          deviceIdentifier: deviceIdentifier,
          fullMetadata: fullMetadata,
          payloadZIP: payloadZIP,
          preflight: preflight,
          targetPlan: targetPlan,
          preparedStub: preparedStub,
          ownerBootstrapRecord: ownerBootstrapRecord,
          authorization: authorization,
          scratchDirectory: runScratch,
          journal: journal
        )
        try journal.appendEvent(planDigest: request.planDigest, name: "recovery_handoff_started")
        try runStage3Bless(
          target: stage3Target,
          authorization: authorization,
          planDigest: request.planDigest,
          journal: journal
        )
        try journal.appendCompletion(planDigest: request.planDigest, outcome: "awaiting_recovery")
        return try journal.readTranscriptData()
      }

      // Records 0, 1, 2, 3: pre-mutation fresh admission and execution.
      let liveTopology = try dependencies.topologyProbe()
      let planner = NativeInstallPlanner(signedHardwareProfile: package.resolvedHardwareProfile)
      let inspectionOutput = try planner.inspect(
        topology: liveTopology,
        firmware: hostFirmware,
        metadata: fullMetadata.toPlannerMetadata(),
        requireFirmwareEligibility: true
      )
      guard inspectionOutput.validated.support == .supported,
        let liveValidatedInventory = inspectionOutput.validated.inventory
      else {
        throw FirmwareEligibilityError.unsupportedDevice(hostFirmware.deviceClass)
      }
      guard liveTopology.partitions.count + 4 <= 32 else {
        throw NativeStage1LiveAdapterError.reconstructionFailed(
          "projected physical partition count exceeds 32")
      }

      let inspectionMessage = EngineInspectionMessage(
        deviceIdentifier: deviceIdentifier,
        support: "supported"
      )
      let liveInventoryMessage = EngineInventoryMessage(
        layoutDigest: liveValidatedInventory.layoutDigest,
        systemStoreIdentifier: liveValidatedInventory.systemStoreIdentifier,
        candidates: liveValidatedInventory.candidates.map {
          EngineInstallCandidate(
            kind: $0.kind,
            sourceIdentifier: $0.sourceIdentifier,
            offsetBytes: $0.offsetBytes,
            lengthBytes: $0.lengthBytes,
            minimumInstallBytes: $0.minimumInstallBytes,
            minimumContainerBytes: $0.minimumContainerBytes,
            identityDigest: $0.identityDigest,
            recommendedInstallBytes: $0.recommendedInstallBytes,
            recommendedContainerBytes: $0.recommendedContainerBytes
          )
        }
      )

      // Record 1: inspection
      try journal.appendInspection(inspectionMessage)
      // Record 2: inventory (with exact Record 2 merge semantics when resuming at record 2)
      let effectiveInventory: EngineInventoryMessage
      if state == .planned {
        // Record 3: re-admit against LIVE geometry (`omarchy_runtime.py:230-237`).
        effectiveInventory = liveInventoryMessage
      } else {
        effectiveInventory = try journal.recordOrMergeInventory(liveInventoryMessage)
      }

      // Admit plan via NativeInstallPlanner against `effectiveInventory`.
      let admittedPlan = try admitFreshPlan(
        planner: planner,
        inspection: inspectionMessage,
        inventory: effectiveInventory,
        request: request,
        identity: identity
      )
      try journal.appendPlan(admittedPlan)

      // Run Stage 0 preflight (boardID, IPSW, full-OS ZIP, Stage 1 dry-run,
      // Recovery template audit) before any disk mutation.
      // Already verified by `planner.inspect(..., requireFirmwareEligibility: true)`.
      let preflight = try runStage0Preflight(
        package: package,
        hostFirmware: hostFirmware,
        fullMetadata: fullMetadata,
        payloadZIP: payloadZIP,
        scratchDirectory: runScratch,
        journal: journal,
        requireDeviceAndFirmwareChecks: false
      )
      defer { preflight.recoveryTemplate.remove() }

      // Verify non-purgeable staging free space before ANY disk mutation.
      try NativeStubStagingRequirement.conservative(
        forStubVersion: preflight.selectedIPSW.version
      ).verify(at: runScratch, freeBytesProvider: dependencies.stagingFreeBytesProvider)

      // Verify pinned IPSW size, BuildManifest SHA-256, and BuildNumber
      // BEFORE Stage 1 shrinks APFS or creates the stub partition.
      if let pin = preflight.selectedIPSW.pin, let boardID = hostFirmware.boardID {
        let hostIdentity = StubHostIdentity(
          deviceIdentifier: deviceIdentifier,
          deviceClass: hostFirmware.deviceClass,
          boardID: boardID,
          chipID: hostFirmware.chipID
        )
        try dependencies.ipswPinVerifier(
          preflight.selectedIPSWURL,
          preflight.selectedIPSW.version,
          pin,
          hostIdentity,
          runScratch
        )
      }

      let targetPlan = try buildTargetPartitionPlan(
        request: request,
        recordedInventory: effectiveInventory,
        stubSizeBytes: preflight.stubSizeBytes,
        fullMetadata: fullMetadata
      )

      // Stage 1: APFS target preparation with exact 5-step clean 4→3 rollback.
      let preparedStub = try runStage1PrepareTarget(
        targetPlan: targetPlan,
        authorization: authorization,
        planDigest: request.planDigest,
        journal: journal,
        lastRollbackOutcome: &lastRollbackOutcome
      )

      // Stage 2: Stub, OS partitions, raw image writes, firmware, ESP, boot object, Recovery.
      let stage3Target = try await runStage2StubAndESP(
        package: package,
        request: request,
        hostFirmware: hostFirmware,
        deviceIdentifier: deviceIdentifier,
        fullMetadata: fullMetadata,
        payloadZIP: payloadZIP,
        preflight: preflight,
        targetPlan: targetPlan,
        preparedStub: preparedStub,
        ownerBootstrapRecord: ownerBootstrapRecord,
        authorization: authorization,
        scratchDirectory: runScratch,
        journal: journal
      )

      // Stage 3: Bless startup disk & prepare for Step 2.
      try journal.appendEvent(planDigest: request.planDigest, name: "recovery_handoff_started")
      try runStage3Bless(
        target: stage3Target,
        authorization: authorization,
        planDigest: request.planDigest,
        journal: journal
      )
      try journal.appendCompletion(planDigest: request.planDigest, outcome: "awaiting_recovery")
      return try journal.readTranscriptData()
    }

    // MARK: - Stage 0: Preflight

    /// Validates a selected stub restore URL in Stage 0 preflight. Accepts any
    /// `.ipsw` allowed by `CompiledHardwareCapabilityCeiling.isAllowedIPSWURL`,
    /// or an exact compiled-in OTA `.zip` entry from
    /// `FirmwareCatalog.compiledOTAURLs` that also passes
    /// `StubIPSWURLValidator.validateRemoteURL` (HTTPS, `updates.cdn-apple.com`,
    /// no port, credentials, query, fragment, `%`, or path traversal).
    /// Signed-catalog URL checks stay `.ipsw`-only.
    public static func isAllowedSelectedRestoreURL(_ url: URL) -> Bool {
      if CompiledHardwareCapabilityCeiling.isAllowedIPSWURL(url) {
        return true
      }
      guard url.path.lowercased().hasSuffix(".zip"),
        FirmwareCatalog.compiledOTAURLs.contains(url.absoluteString)
      else {
        return false
      }
      return (try? StubIPSWURLValidator.validateRemoteURL(url)) != nil
    }

    private func runStage0Preflight(
      package: ImportedEngineHandoffPackage,
      hostFirmware: HostFirmwareProfile,
      fullMetadata: NativeFullOSPackageMetadata,
      payloadZIP: PayloadZIPArchive,
      scratchDirectory: URL,
      journal: NativeStage1ExecutionJournal,
      requireDeviceAndFirmwareChecks: Bool,
      preparedStubSizeBytes: UInt64? = nil
    ) throws -> PreflightResult {
      let start = Date()
      do {
        guard hostFirmware.boardID != nil else {
          throw NativeStage1LiveAdapterError.commandFailed(
            command: "IODeviceTree:/chosen",
            detail: "host board-id is unavailable from IODeviceTree:/chosen"
          )
        }

        let catalog = effectiveFirmwareCatalog(profile: package.resolvedHardwareProfile)
        let selectedIPSW: FirmwareIPSWEntry
        let stubSizeBytes: UInt64
        if let preparedStubSizeBytes {
          if requireDeviceAndFirmwareChecks {
            try fullMetadata.toPlannerMetadata().validateDeviceQualification(
              deviceClass: hostFirmware.deviceClass)
          }
          let resumed = try selectResumeIPSW(
            catalog: catalog,
            host: hostFirmware,
            supportedFirmware: fullMetadata.supportedFirmware,
            preparedStubSizeBytes: preparedStubSizeBytes
          )
          selectedIPSW = resumed.ipsw
          stubSizeBytes = resumed.stubSizeBytes
          if requireDeviceAndFirmwareChecks, package.resolvedHardwareProfile != nil {
            guard catalog.isSupported(host: hostFirmware, expert: false) else {
              throw FirmwareEligibilityError.unsupportedDevice(hostFirmware.deviceClass)
            }
            let compiled = try selectResumeIPSW(
              catalog: FirmwareCatalog.current,
              host: hostFirmware,
              supportedFirmware: fullMetadata.supportedFirmware,
              preparedStubSizeBytes: preparedStubSizeBytes
            )
            guard compiled.stubSizeBytes == stubSizeBytes else {
              throw NativePlanningError.signedProfileStubSizeDivergence(
                compiledBytes: compiled.stubSizeBytes,
                profileBytes: stubSizeBytes
              )
            }
            guard compiled.ipsw.version == selectedIPSW.version,
              compiled.ipsw.url == selectedIPSW.url
            else {
              throw NativePlanningError.signedProfileFirmwareSelectionDivergence(
                compiledVersion: compiled.ipsw.version,
                profileVersion: selectedIPSW.version
              )
            }
          }
        } else {
          if requireDeviceAndFirmwareChecks {
            try fullMetadata.toPlannerMetadata().validateDeviceQualification(
              deviceClass: hostFirmware.deviceClass)
            let (minver, available) = try catalog.availableIPSWs(
              host: hostFirmware,
              supportedFirmware: fullMetadata.supportedFirmware,
              expert: false
            )
            try catalog.requireAvailable(host: hostFirmware, minver: minver, available: available)
            try FirmwareCatalog.current.validateSignedHardwareProfileCompatibility(
              host: hostFirmware,
              supportedFirmware: fullMetadata.supportedFirmware,
              signedHardwareProfile: package.resolvedHardwareProfile,
              compiledAvailable: try FirmwareCatalog.current.availableIPSWs(
                host: hostFirmware,
                supportedFirmware: fullMetadata.supportedFirmware,
                expert: false
              ).available
            )
          }

          selectedIPSW = try selectDefaultIPSW(
            catalog: catalog,
            host: hostFirmware,
            supportedFirmware: fullMetadata.supportedFirmware
          )
          stubSizeBytes = catalog.stubSizeBytes(
            forVersion: selectedIPSW.version,
            chipID: hostFirmware.chipID
          )
        }
        guard let selectedIPSWURL = URL(string: selectedIPSW.url),
          Self.isAllowedSelectedRestoreURL(selectedIPSWURL)
        else {
          throw AppleStubBuilderError.disallowedIPSWURL(selectedIPSW.url)
        }

        // Validate host firmware metadata eagerly (checking sfrRestoreVersion).
        _ = try buildFirmwareHostMetadata(
          hostFirmware: hostFirmware,
          fullMetadata: fullMetadata
        )

        // Complete Recovery payload / template validation BEFORE resolving the
        // boot strategy so `.standardMachO` is gated on the actual staged
        // Recovery app's declared `OmarchyRecoveryBootModes`.
        let recoveryTemplate = try prepareAndAuditRecoveryTemplateInPreflight(
          package: package,
          fullMetadata: fullMetadata,
          payloadZIP: payloadZIP,
          scratchDirectory: scratchDirectory
        )
        var returnedTemplate = false
        defer {
          if !returnedTemplate {
            recoveryTemplate.remove()
          }
        }

        let hasNativeRecovery =
          fullMetadata.usesNativeRecoveryPayload || package.recoveryTemplateURL != nil
        let strategy = try Stage1BootObjectBuilder.resolveStrategy(
          deviceClass: hostFirmware.deviceClass,
          chipID: UInt64(hostFirmware.chipID),
          osFirmware: selectedIPSW.version,
          espMembers: payloadZIP.nonDirectoryESPMembers,
          commonStage1Policy: fullMetadata.auroraStage1,
          nativeRecoveryGUI: hasNativeRecovery,
          allowStandardMachO: recoveryTemplate.supportsStandardMachO
        )
        guard recoveryTemplate.supportedBootModes.contains(strategy.bootMode) else {
          throw BootAndRecoveryStagingError.unsupportedBootStrategy(
            "Recovery template does not declare support for boot mode \(strategy.bootMode.rawValue)"
          )
        }

        // Full-OS payload validation (including strategy-selected Stage 1/2 members).
        try payloadZIP.validateFullOSPackage(metadata: fullMetadata, strategy: strategy)

        // Validate ESP board layout upfront AND validate the ACTUAL selected
        // Stage 2 source member (including pre-Mach-O board-specific members
        // like `esp/m1n1/boot-j700.bin`) is present and non-empty BEFORE any
        // disk mutation!
        let swiftESPLayout = try ESPBoardLayout.plan(
          deviceClass: hostFirmware.deviceClass,
          osFirmware: selectedIPSW.version,
          members: payloadZIP.nonDirectoryESPMembers,
          strategy: strategy
        )
        let targetStage2Relative =
          strategy.bootMode == .macho
          ? AuraStage1Format.confinedStage2Path
          : AuraStage1Format.standardStage2Path
        let selectedStage2Members = swiftESPLayout.compactMap { member, destination in
          destination == targetStage2Relative ? member : nil
        }
        guard selectedStage2Members.count == 1,
          let stage2SourceMember = selectedStage2Members.first,
          let stage2Info = payloadZIP.memberInfo(at: stage2SourceMember),
          stage2Info.uncompressedSize > 0
        else {
          throw PayloadZIPArchiveError.emptyRequiredMember(
            selectedStage2Members.first ?? "esp/\(targetStage2Relative)"
          )
        }
        let maxStage2Bytes =
          strategy.bootMode == .macho
          ? UInt64(Stage1BootObjectBuilder.maxConfinedStage2Bytes)
          : UInt64(Stage1BootObjectBuilder.maxStandardStage2Bytes)
        if stage2Info.uncompressedSize > maxStage2Bytes {
          let label = strategy.bootMode == .macho ? "16 MiB confined" : "256 MiB standard"
          throw PayloadZIPArchiveError.invalidArchive(
            "selected Stage 2 \(stage2SourceMember) exceeds \(label) limit")
        }

        // Refuse signed edge images whose kernel is known to be too old for
        // macOS 27.2 on the five M3 boards before any disk mutation.
        try M3Firmware272PayloadRequirements.validate(
          deviceClass: hostFirmware.deviceClass,
          osFirmware: selectedIPSW.version,
          payloadZIP: payloadZIP
        )

        // Dry-run Stage 1 boot object validation.
        switch strategy {
        case .confinedMachO(let selection):
          let machoBytes = try payloadZIP.readMemberData(
            at: selection.stage1Member, maximumBytes: 64 * 1_024 * 1_024)
          try Stage1BootObjectBuilder.validateMachOStage1(image: machoBytes)
        case .standardMachO(let selection):
          let machoBytes = try payloadZIP.readMemberData(
            at: selection.stage1Member, maximumBytes: 64 * 1_024 * 1_024)
          try Stage1BootObjectBuilder.validateMachOStage1(
            image: machoBytes,
            stage2Path: AuraStage1Format.standardStage2Path
          )
        case .commonAuroraRaw(let spec), .boardAuroraRaw(let spec):
          let rawBytes = try payloadZIP.readMemberData(
            at: spec.member, maximumBytes: 64 * 1_024 * 1_024)
          try Stage1BootObjectBuilder.validateRawAuroraStage1(
            image: rawBytes,
            nextObject: fullMetadata.nextObject,
            proxyWindowMs: spec.proxyWindowMs
          )
        case .legacyM1N1:
          let m1n1Base = try readLegacyM1N1BaseImage(from: package)
          guard !m1n1Base.isEmpty else {
            throw BootAndRecoveryStagingError.invalidLegacyM1N1Input("base m1n1 image is empty")
          }
        }

        let iconBytes = try payloadZIP.readMemberData(
          at: fullMetadata.icon, maximumBytes: 16 * 1_024 * 1_024)
        guard !iconBytes.isEmpty else {
          throw PayloadZIPArchiveError.emptyRequiredMember(fullMetadata.icon)
        }

        journal.recordPerformance(
          phase: "preflight",
          seconds: Date().timeIntervalSince(start),
          outcome: "completed"
        )
        returnedTemplate = true
        return PreflightResult(
          selectedIPSW: selectedIPSW,
          selectedIPSWURL: selectedIPSWURL,
          stubSizeBytes: stubSizeBytes,
          strategy: strategy,
          swiftESPLayout: swiftESPLayout,
          iconBytes: iconBytes,
          recoveryTemplate: recoveryTemplate
        )
      } catch {
        journal.recordPerformance(
          phase: "preflight",
          seconds: Date().timeIntervalSince(start),
          outcome: "failed"
        )
        throw error
      }
    }

    private func prepareAndAuditRecoveryTemplateInPreflight(
      package: ImportedEngineHandoffPackage,
      fullMetadata: NativeFullOSPackageMetadata,
      payloadZIP: PayloadZIPArchive,
      scratchDirectory: URL
    ) throws -> PreflightRecoveryTemplate {
      if fullMetadata.usesNativeRecoveryPayload {
        let extracted = try payloadZIP.extractPayloadRecoveryTemplate(into: scratchDirectory)
        do {
          let audit = try RecoveryBundleInventory.computeAudit(
            for: extracted.appURL,
            options: strictRecoveryWalkOptions
          )
          let manifestData = try Data(contentsOf: extracted.manifestURL)
          let expectedManifest = try RecoveryBundleInventory.decodeManifest(manifestData)
          guard expectedManifest == audit.inventory else {
            throw BootAndRecoveryStagingError.recoveryStagingFailed(
              "payload Recovery template differs from manifest")
          }
          // Derive a payload-bound pinned CDHash requirement directly from the
          // catalog-authenticated payload app (handling ad-hoc-signed channel
          // images without conflating them with the installer's bundled template
          // Developer ID or CDHash identity).
          let requirement = try dependencies.payloadRecoverySigningRequirementResolver(
            extracted.appURL)
          guard HelperCodeSigningIdentity.isAcceptedRecoveryRequirement(requirement) else {
            throw BootAndRecoveryStagingError.invalidSigningRequirement(
              "payload Recovery template signing requirement is invalid")
          }
          try dependencies.recoverySignatureVerifier.verifyBundle(
            at: extracted.appURL,
            requirement: requirement
          )
          return .payload(
            extracted,
            requirement: requirement,
            supportedBootModes: audit.supportedBootModes
          )
        } catch {
          extracted.remove()
          throw error
        }
      }

      // Absent `recovery_gui`: intentional stricter Step 4 admission requiring
      // `package.recoveryTemplateURL`.
      guard package.recoveryTemplateURL != nil else {
        throw NativeRecoveryTemplateError.unavailable
      }
      let prepared = try dependencies.prepareHelperRecoveryTemplate(package)
      do {
        let audit = try RecoveryBundleInventory.computeAudit(
          for: prepared.app,
          options: strictRecoveryWalkOptions
        )
        return .helper(prepared, supportedBootModes: audit.supportedBootModes)
      } catch {
        prepared.remove()
        throw error
      }
    }

    private var strictRecoveryWalkOptions: RecoveryBundleInventory.WalkOptions {
      .init(
        requiredOwner: dependencies.expectedOwner,
        rejectGroupOrWorldWritable: true,
        requireExecutableBit: true,
        ignoreAppleDoubleSidecars: false,
        requireLocalizedLaunchName: false,
        allowMacOSQuarantineXattr: false
      )
    }

    private func resolveResumeTemplateSupportedBootModes(
      package: ImportedEngineHandoffPackage,
      fullMetadata: NativeFullOSPackageMetadata,
      payloadZIP: PayloadZIPArchive
    ) throws -> Set<RecoveryBootMode> {
      if fullMetadata.usesNativeRecoveryPayload {
        let infoPath =
          PayloadZIPArchive.recoveryAppPrefix + RecoveryBundleInventory.infoPlistRelativePath
        let infoData = try payloadZIP.readMemberData(
          at: infoPath,
          maximumBytes: RecoveryBundleInventory.maxFileBytes
        )
        return try RecoveryBundleInventory.supportedBootModes(fromInfoPlistData: infoData)
      }
      if package.recoveryTemplateURL != nil {
        let prepared = try dependencies.prepareHelperRecoveryTemplate(package)
        defer { prepared.remove() }
        let audit = try RecoveryBundleInventory.computeAudit(
          for: prepared.app,
          options: strictRecoveryWalkOptions
        )
        return audit.supportedBootModes
      }
      return RecoveryBundleInventory.legacyDefaultSupportedBootModes
    }

    // MARK: - Stage 1: APFS Target Preparation + Clean 4→3 Rollback

    private func runStage1PrepareTarget(
      targetPlan: TargetPartitionPlan,
      authorization: MachineOwnerAuthorization,
      planDigest: String,
      journal: NativeStage1ExecutionJournal,
      lastRollbackOutcome: inout JournalRollbackOutcome?
    ) throws -> PreparedStubTarget {
      let partitioner = NativeTargetPartitioner(runner: dependencies.partitionCommandRunner)
      let prebootContext = PrebootMutationContext(
        hasPrimaryOS: true,
        bootMode: "macOS",
        authenticatedOwner: authorization.username,
        prebootAdminUsers: dependencies.readPrebootAdminUsers()
      )

      // Exact 5-step sequence:
      // 1. Read-only preflight
      // 2. Retain verified plan-bound snapshot
      let preflightSnapshot = try partitioner.preflight(
        plan: targetPlan,
        prebootContext: prebootContext
      )
      // 3. Append record 4 (`apfs_preparation_started`)
      try journal.appendEvent(planDigest: planDigest, name: "apfs_preparation_started")
      let appendedIntent = true

      // 4. Execute `prepareTarget`
      let start = Date()
      let preparedStub: PreparedStubTarget
      do {
        preparedStub = try partitioner.prepareTarget(
          plan: targetPlan,
          preflightSnapshot: preflightSnapshot,
          prebootContext: prebootContext
        )
        journal.recordPerformance(
          phase: "prepare_target",
          seconds: Date().timeIntervalSince(start),
          outcome: "completed"
        )
      } catch let partError as TargetPartitioningError {
        journal.recordPerformance(
          phase: "prepare_target",
          seconds: Date().timeIntervalSince(start),
          outcome: "failed"
        )
        // 5. Evaluate clean 4→3 rollback strictly for eligible non-geometry errors.
        if appendedIntent,
          partitioner.isCleanPreMutationAbort(
            for: partError,
            plan: targetPlan,
            preflightSnapshot: preflightSnapshot,
            prebootContext: prebootContext
          )
        {
          lastRollbackOutcome = journal.rollbackUncommittedEvent(
            "apfs_preparation_started",
            fsyncDirectory: dependencies.rollbackFsyncDirectory
          )
        }
        throw partError
      } catch {
        journal.recordPerformance(
          phase: "prepare_target",
          seconds: Date().timeIntervalSince(start),
          outcome: "failed"
        )
        throw error
      }

      try journal.appendCheckpoint(
        planDigest: planDigest,
        identifier: "apfs-target-prepared",
        phase: "apfs_preparation",
        evidenceData: preparedStub.targetEvidenceJSON
      )
      return preparedStub
    }

    // MARK: - Stage 2: Stub, OS Partitions, Raw Images, Firmware, ESP, Boot Object, Recovery

    private func runStage2StubAndESP(
      package: ImportedEngineHandoffPackage,
      request: HelperExecutionRequest,
      hostFirmware: HostFirmwareProfile,
      deviceIdentifier: String,
      fullMetadata: NativeFullOSPackageMetadata,
      payloadZIP: PayloadZIPArchive,
      preflight: PreflightResult,
      targetPlan: TargetPartitionPlan,
      preparedStub: PreparedStubTarget,
      ownerBootstrapRecord: SourceBootstrapOwnerRecord,
      authorization: MachineOwnerAuthorization,
      scratchDirectory: URL,
      journal: NativeStage1ExecutionJournal
    ) async throws -> ReconstructedStage3Target {
      // Re-verify non-purgeable staging free space after APFS shrink BEFORE
      // recording `stub_and_esp_started` so a shortfall never leaves the
      // journal in an ambiguous non-resumable state.
      try NativeStubStagingRequirement.conservative(
        forStubVersion: preflight.selectedIPSW.version
      ).verify(at: scratchDirectory, freeBytesProvider: dependencies.stagingFreeBytesProvider)

      try journal.appendEvent(planDigest: request.planDigest, name: "stub_and_esp_started")
      let start = Date()
      do {
        guard let boardID = hostFirmware.boardID else {
          throw NativeStage1LiveAdapterError.commandFailed(
            command: "IODeviceTree:/chosen",
            detail: "host board-id is unavailable from IODeviceTree:/chosen"
          )
        }

        // 1. Build Apple Silicon APFS stub (extracting normalized FUD firmware
        //    during the same IPSW archive session!).
        let fudDir = scratchDirectory.appendingPathComponent("fud-firmware", isDirectory: true)
        guard Darwin.mkdir(fudDir.path, 0o700) == 0 else {
          throw NativeStage1JournalError.ioFailed(operation: "mkdir(fudDir)", errno: errno)
        }
        let stubRequest = StubBuildRequest(
          targetPartition: preparedStub.partition.identifier,
          expectedPartitionUUID: preparedStub.partition.uuid,
          expectedDisk: request.storeIdentifier,
          expectedOffsetBytes: preparedStub.partition.offsetBytes,
          expectedSizeBytes: preparedStub.partition.sizeBytes,
          sourceOSVolumeGroupUUID: ownerBootstrapRecord.sourceGroupUUID,
          host: StubHostIdentity(
            deviceIdentifier: deviceIdentifier,
            deviceClass: hostFirmware.deviceClass,
            boardID: boardID,
            chipID: hostFirmware.chipID
          ),
          ipsw: .remoteHTTPS(
            version: preflight.selectedIPSW.version, url: preflight.selectedIPSWURL),
          volumeLabel: fullMetadata.defaultOSName,
          machineOwner: authorization.username,
          logoIconData: preflight.iconBytes,
          fudFirmwareOutputDirectory: fudDir,
          stagingParentDirectory: scratchDirectory,
          expectedPin: preflight.selectedIPSW.pin
        )
        let stubBuilder = dependencies.stubBuilderFactory()
        let stubResult = try await stubBuilder.buildStub(stubRequest)

        // 2. Create EFI, Boot, Root partitions and persist removal-compatible
        //    pre-write receipt BEFORE any raw write.
        let partitioner = NativeTargetPartitioner(runner: dependencies.partitionCommandRunner)
        let layout = try partitioner.createOSPartitionsAndRecordReceipt(
          plan: targetPlan,
          preparedStub: preparedStub,
          removalPartitionsReceiptURL: journal.partitionsReceiptURL
        )

        // 3. Stream Boot and Root raw images directly from verified payload.zip FD,
        //    recording independent `image_write`, `image_flush`, and `image_readback`
        //    timings (`omarchy_image.py:71, 89, 104`).
        let rawWriter = try NativeRawPartitionWriter(deviceOpener: dependencies.rawDeviceOpener)

        let bootSource = try payloadZIP.openRawImageSource(for: "boot.img")
        let bootResult = try rawWriter.writeImage(
          source: bootSource,
          target: RawPartitionTarget(
            partitionIdentifier: layout.boot.identifier,
            partitionUUID: layout.boot.uuid,
            partitionSizeBytes: layout.boot.sizeBytes
          ),
          authorization: RawPartitionWriteAuthorization(
            role: .boot,
            receipt: layout.receipt,
            liveVerifier: dependencies.livePartitionVerifier
          ),
          readbackPolicy: .verifyReadback(),
          phaseObserver: { phase, seconds, outcome, bytes in
            let extra: [String: Any] =
              phase == "image_readback"
              ? ["partition": layout.boot.identifier, "bytes": bytes]
              : ["image": "boot.img", "bytes": bytes]
            journal.recordPerformance(
              phase: phase,
              seconds: seconds,
              outcome: outcome,
              extraFields: extra
            )
          }
        )

        let rootSource = try payloadZIP.openRawImageSource(for: "root.img")
        let rootReadbackPolicy: RawPartitionReadbackPolicy =
          dependencies.fullReadback ? .verifyReadback() : .writeFlushedOnly
        let rootResult = try rawWriter.writeImage(
          source: rootSource,
          target: RawPartitionTarget(
            partitionIdentifier: layout.root.identifier,
            partitionUUID: layout.root.uuid,
            partitionSizeBytes: layout.root.sizeBytes
          ),
          authorization: RawPartitionWriteAuthorization(
            role: .root,
            receipt: layout.receipt,
            liveVerifier: dependencies.livePartitionVerifier
          ),
          readbackPolicy: rootReadbackPolicy,
          phaseObserver: { phase, seconds, outcome, bytes in
            let extra: [String: Any] =
              phase == "image_readback"
              ? ["partition": layout.root.identifier, "bytes": bytes]
              : ["image": "root.img", "bytes": bytes]
            journal.recordPerformance(
              phase: phase,
              seconds: seconds,
              outcome: outcome,
              extraFields: extra
            )
          }
        )

        // 4. Async Neo range prep (26B123 on 27.2, 25G83 on 26.6.2) or covered
        //    Broadcom sealed IPSW Wi-Fi extraction -> PrivilegedFirmwareAcquisition
        //    -> Offline Parser. `vendorfw/manifest.txt` stays strictly FILE/LINK;
        //    Wi-Fi provenance is recorded in the Stage 1 journal.
        let neoRadioFiles: [LiveCapturedFileSource]
        let stubWiFiFiles: [LiveCapturedFileSource]
        let skipHostWiFiRead: Bool
        var pendingWiFiProvenance: (seconds: TimeInterval, fields: [String: String])?
        if hostFirmware.deviceClass == "j700ap" {
          let neoStart = Date()
          let is272 = preflight.selectedIPSW.version == "27.2"
          let neoPrep =
            is272
            ? try await dependencies.prepareNeo26B123Radio(
              scratchDirectory,
              fullMetadata.requiredNeoPeripherals.contains(.radio)
            )
            : try await dependencies.prepareNeo25G83Radio(
              scratchDirectory,
              fullMetadata.requiredNeoPeripherals.contains(.radio)
            )
          let neoSeconds = Date().timeIntervalSince(neoStart)
          for warning in neoPrep.warnings {
            journal.recordPerformance(
              phase: "neo_radio_firmware",
              seconds: neoSeconds,
              outcome: "completed",
              extraFields: ["warning": warning]
            )
          }
          neoRadioFiles = neoPrep.files
          stubWiFiFiles = []
          skipHostWiFiRead = true
        } else {
          neoRadioFiles = []
          let machine =
            hostFirmware.deviceClass.hasSuffix("ap")
            ? String(hostFirmware.deviceClass.dropLast(2))
            : hostFirmware.deviceClass
          let isCoveredIPSW = try RadioFirmwareRestoreImages.covers(
            stubSource: preflight.selectedIPSWURL,
            machine: machine
          )
          if isCoveredIPSW {
            let wifiStart = Date()
            let board = try NativeSystemWiFiFirmware.board()
            guard
              let extracted = try await dependencies.prepareStubWiFi(
                preflight.selectedIPSWURL,
                machine,
                board,
                scratchDirectory
              ),
              !extracted.files.isEmpty
            else {
              throw RadioFirmwareRestoreImageError.boardMissingForMachine(
                build: preflight.selectedIPSWURL.lastPathComponent,
                machine: machine
              )
            }
            stubWiFiFiles = extracted.files
            skipHostWiFiRead = true
            pendingWiFiProvenance = (
              seconds: Date().timeIntervalSince(wifiStart),
              fields: [
                "wifi_source": extracted.provenance,
                "wifi_board": extracted.board,
              ]
            )
          } else {
            let centauriResolution = NativeCentauriFirmware.resolve(
              identity: stubResult.selectedIdentity
            )
            if centauriResolution.plan != nil || centauriResolution.problem != nil {
              stubWiFiFiles = []
              skipHostWiFiRead = true
              pendingWiFiProvenance = (
                seconds: 0,
                fields: ["wifi_source": "stub:centauri"]
              )
            } else {
              stubWiFiFiles = []
              skipHostWiFiRead = false
              pendingWiFiProvenance = (
                seconds: 0,
                fields: ["wifi_source": "stub:recovery"]
              )
            }
          }
        }

        let audioStart = Date()
        let audioTuningPrep = try await dependencies.prepareAudioTuning(scratchDirectory)
        let audioSeconds = Date().timeIntervalSince(audioStart)

        let fwMachine =
          hostFirmware.deviceClass.hasSuffix("ap")
          ? String(hostFirmware.deviceClass.dropLast(2))
          : hostFirmware.deviceClass
        let displayStart = Date()
        let displayCalPrep = try await dependencies.prepareDisplayCalibration(
          preflight.selectedIPSWURL,
          fwMachine,
          scratchDirectory
        )
        let displaySeconds = Date().timeIntervalSince(displayStart)

        let ispStart = Date()
        let ispANEPrep = try await dependencies.prepareISPANE(
          preflight.selectedIPSWURL,
          fwMachine,
          scratchDirectory
        )
        let ispSeconds = Date().timeIntervalSince(ispStart)

        let firmwareHostMeta = try buildFirmwareHostMetadata(
          hostFirmware: hostFirmware,
          fullMetadata: fullMetadata
        )
        let fwRequest = FirmwareAcquisitionRequest.standard(for: firmwareHostMeta)
        final class WarningCollector: @unchecked Sendable {
          private let lock = NSLock()
          private var items: [String] = []
          func append(_ warning: String) {
            lock.lock()
            items.append(warning)
            lock.unlock()
          }
          func snapshot() -> [String] {
            lock.lock()
            defer { lock.unlock() }
            return items
          }
        }
        let acquisitionWarnings = WarningCollector()
        let fwReader = dependencies.firmwareInputReaderFactory(
          NativeFirmwareReaderInput(
            storeIdentifier: request.storeIdentifier,
            stubResult: stubResult,
            fudFirmwareDirectory: fudDir,
            preExtractedNeoRadioFiles: neoRadioFiles,
            preExtractedStubWiFiFiles: stubWiFiFiles,
            preExtractedAudioTuningFiles: audioTuningPrep.files,
            preExtractedDisplayCalibrationFiles: displayCalPrep.files,
            preExtractedISPANEFile: ispANEPrep.file,
            skipInstalledSystemWiFiRead: skipHostWiFiRead,
            scratchParentDirectory: scratchDirectory,
            onWarning: { acquisitionWarnings.append($0) }
          )
        )
        let acqParent = scratchDirectory.appendingPathComponent("fw-acq", isDirectory: true)
        let parserOutputDir = scratchDirectory.appendingPathComponent(
          "fw-parsed", isDirectory: true)
        guard Darwin.mkdir(acqParent.path, 0o700) == 0,
          Darwin.mkdir(parserOutputDir.path, 0o700) == 0
        else {
          throw NativeStage1JournalError.ioFailed(operation: "mkdir(fw dirs)", errno: errno)
        }
        let firmwareStart = Date()
        let acquiredBundle = try PrivilegedFirmwareAcquisition(
          expectedOwner: dependencies.expectedOwner
        ).acquire(
          request: fwRequest,
          reader: fwReader,
          stagingParentDirectory: acqParent
        )
        let parsedFirmware = try dependencies.offlineFirmwareParser.parse(
          bundle: acquiredBundle,
          outputDirectory: parserOutputDir
        )
        // Record actual Wi-Fi provenance only after acquisition & parsing succeed.
        if let pendingWiFiProvenance {
          var fields = pendingWiFiProvenance.fields
          if fields["wifi_source"] == "stub:centauri" {
            let centauriUnavailable =
              acquiredBundle.manifest.ipswInputs.centauriFiles.isEmpty
              || parsedFirmware.warnings.contains { $0.code == "centauri_firmware_skipped" }
            if centauriUnavailable {
              fields["wifi_source"] = "stub:centauri-unavailable"
            }
          } else if !skipHostWiFiRead {
            switch parsedFirmware.selectedWiFiFromSystem {
            case true?:
              fields["wifi_source"] = "host:system-wifi"
            case false?:
              fields["wifi_source"] = "stub:recovery"
            case nil:
              fields["wifi_source"] = "unknown"
            }
          }
          journal.recordPerformance(
            phase: "stub_wifi_firmware",
            seconds: pendingWiFiProvenance.seconds,
            outcome: "completed",
            extraFields: fields
          )
        }
        var installerLogNotes: [String] = []
        if !audioTuningPrep.files.isEmpty {
          var audioFields: [String: String] = [
            "audio_tuning_files": String(audioTuningPrep.files.count)
          ]
          if let provenance = audioTuningPrep.provenance {
            audioFields["audio_tuning_source"] = provenance
          }
          journal.recordPerformance(
            phase: "audio_tuning_firmware",
            seconds: audioSeconds,
            outcome: "completed",
            extraFields: audioFields
          )
        } else if let reason = audioTuningPrep.skippedReason {
          let warning = NativeAudioTuningInputs.summaryWarning(reason: reason)
          installerLogNotes.append(warning)
          journal.recordPerformance(
            phase: "audio_tuning_firmware",
            seconds: audioSeconds,
            outcome: "completed",
            extraFields: [
              "warning_code": "speaker_tuning_skipped",
              "warning": warning,
            ]
          )
        }
        if !displayCalPrep.files.isEmpty {
          var displayFields: [String: String] = [
            "display_calibration_files": String(displayCalPrep.files.count)
          ]
          if let provenance = displayCalPrep.provenance {
            displayFields["display_calibration_source"] = provenance
          }
          journal.recordPerformance(
            phase: "display_calibration_firmware",
            seconds: displaySeconds,
            outcome: "completed",
            extraFields: displayFields
          )
        } else if let reason = displayCalPrep.skippedReason {
          let warning = "Display calibration tables were not collected (\(reason))."
          installerLogNotes.append(warning)
          journal.recordPerformance(
            phase: "display_calibration_firmware",
            seconds: displaySeconds,
            outcome: "completed",
            extraFields: [
              "warning_code": "display_calibration_skipped",
              "warning": warning,
            ]
          )
        }
        if ispANEPrep.file != nil {
          var ispFields: [String: String] = ["isp_ane_files": "1"]
          if let provenance = ispANEPrep.provenance {
            ispFields["isp_ane_source"] = provenance
          }
          journal.recordPerformance(
            phase: "isp_ane_firmware",
            seconds: ispSeconds,
            outcome: "completed",
            extraFields: ispFields
          )
        } else if let reason = ispANEPrep.skippedReason {
          let warning = "Camera ANE networks were not collected (\(reason))."
          installerLogNotes.append(warning)
          journal.recordPerformance(
            phase: "isp_ane_firmware",
            seconds: ispSeconds,
            outcome: "completed",
            extraFields: [
              "warning_code": "isp_ane_skipped",
              "warning": warning,
            ]
          )
        }
        let firmwareSeconds = Date().timeIntervalSince(firmwareStart)
        for warning in acquisitionWarnings.snapshot() {
          installerLogNotes.append(warning)
          journal.recordPerformance(
            phase: "firmware_extract",
            seconds: firmwareSeconds,
            outcome: "completed",
            extraFields: [
              "warning_code": "firmware_input_skipped",
              "warning": warning,
            ]
          )
        }
        for warning in parsedFirmware.warnings {
          installerLogNotes.append(warning.message)
          journal.recordPerformance(
            phase: "firmware_extract",
            seconds: firmwareSeconds,
            outcome: "completed",
            extraFields: [
              "warning_code": warning.code,
              "warning": warning.message,
            ]
          )
        }

        // 5. Mount formatted FAT32 EFI partition and populate ESP, firmware,
        //    installer records, per-board layout (#288), boot object, and Recovery.
        let scopedESPMount = try dependencies.stage3DiskInspector.mountVolumeReadWrite(
          identifier: layout.efi.identifier)
        let espMountURL = scopedESPMount.mountURL
        var attemptedESPRestore = false
        defer {
          if !attemptedESPRestore {
            try? InstalledStubReconstructor.restoreScopedReadWriteMount(
              scopedESPMount,
              identifier: layout.efi.identifier,
              inspector: dependencies.stage3DiskInspector
            )
          }
        }

        try payloadZIP.extractESPTree(to: espMountURL, fileMode: 0o644, directoryMode: 0o755)
        try copyFirmwareOutputs(parsedFirmware, toESPRoot: espMountURL)
        _ = try AppleStubBuilder.collectInstallerData(
          items: stubResult.installerDataItems,
          receipt: stubResult.receipt,
          underRoot: espMountURL
        )
        try ESPBoardLayout.apply(
          layout: preflight.swiftESPLayout,
          allPayloadMembers: payloadZIP.nonDirectoryESPMembers,
          to: espMountURL
        )

        let removalLogEntries = [
          InstallerRemovalLogWriter.PartitionEntry(
            name: preparedStub.partition.identifier,
            offsetBytes: preparedStub.partition.offsetBytes,
            sizeBytes: preparedStub.partition.sizeBytes,
            contentType: "Apple_APFS",
            uuid: preparedStub.partition.uuid
          ),
          InstallerRemovalLogWriter.PartitionEntry(
            name: layout.efi.identifier,
            offsetBytes: layout.efi.offsetBytes,
            sizeBytes: layout.efi.sizeBytes,
            contentType: "EFI",
            uuid: layout.efi.uuid
          ),
          InstallerRemovalLogWriter.PartitionEntry(
            name: layout.boot.identifier,
            offsetBytes: layout.boot.offsetBytes,
            sizeBytes: layout.boot.sizeBytes,
            contentType: "Linux Filesystem",
            uuid: layout.boot.uuid
          ),
          InstallerRemovalLogWriter.PartitionEntry(
            name: layout.root.identifier,
            offsetBytes: layout.root.offsetBytes,
            sizeBytes: layout.root.sizeBytes,
            contentType: "Linux Filesystem",
            uuid: layout.root.uuid
          ),
        ]
        _ = try InstallerRemovalLogWriter.write(
          partitions: removalLogEntries,
          notes: installerLogNotes,
          underESPRoot: espMountURL,
          fsyncFile: dependencies.fsyncFile
        )

        // 6. Finalize Stage 1 boot object at `stubResult.bootObjectURL` BEFORE Recovery staging.
        let finalizedBootObject = try buildFinalizedStage1BootObject(
          strategy: preflight.strategy,
          package: package,
          payloadZIP: payloadZIP,
          fullMetadata: fullMetadata,
          efiUUIDLowercase: layout.efi.uuid.lowercased()
        )
        try writeAtomicPublicFile(
          finalizedBootObject,
          to: stubResult.bootObjectURL,
          mode: 0o644,
          requirePOSIXMode: true
        )

        // 7. Stage native Recovery app & external InstallData with explicit owner bootstrap.
        let recoveryTarget = RecoveryAccountTarget(
          volumeName: fullMetadata.defaultOSName,
          systemUUID: stubResult.systemVolumeUUID.uppercased(),
          dataUUID: stubResult.dataVolumeUUID.uppercased(),
          groupUUID: stubResult.volumeGroupUUID.uppercased(),
          prebootUUID: stubResult.prebootVolumeUUID.uppercased()
        )
        try recoveryTarget.validate()
        let derivedBootstrap = try dependencies.deriveRecoveryBootstrap(
          authorization.username,
          recoveryTarget.groupUUID
        )
        let verifier = dependencies.recoveryStagingVerifierFactory(
          authorization.username,
          preflight.recoveryTemplate.requirement
        )
        let stager = BootAndRecoveryStager(
          signatureVerifier: dependencies.recoverySignatureVerifier,
          targetVerifier: verifier
        )
        _ = try stager.stageFreshRecovery(
          FreshRecoveryStagingRequest(
            target: recoveryTarget,
            espUUID: layout.efi.uuid.uppercased(),
            deviceIdentifier: deviceIdentifier,
            bootMode: preflight.strategy.bootMode,
            systemVolumeURL: stubResult.systemMountURL,
            espMountURL: espMountURL,
            bootObjectURL: stubResult.bootObjectURL,
            templateAppURL: preflight.recoveryTemplate.appURL,
            templateManifestURL: preflight.recoveryTemplate.manifestURL,
            signingRequirement: preflight.recoveryTemplate.requirement,
            bootstrap: derivedBootstrap,
            walkOptions: .init(requiredOwner: dependencies.expectedOwner)
          )
        )

        // Refresh `asahi/installer.log` after Recovery staging (`omarchy_asahi.py:2345-2359`).
        _ = try InstallerRemovalLogWriter.write(
          partitions: removalLogEntries,
          notes: ["Recovery staged cleanly."] + installerLogNotes,
          underESPRoot: espMountURL,
          fsyncFile: dependencies.fsyncFile
        )

        // 8. Verify ESP tree & Startup Options icon readback for installed checkpoint evidence.
        let espTreeCheck = try ESPTreeVerifier.verifyESPTree(
          espMountURL: espMountURL,
          payloadZIP: payloadZIP,
          layout: preflight.swiftESPLayout
        )
        // Restore and verify ESP mount state explicitly before publishing checkpoint 7.
        attemptedESPRestore = true
        try InstalledStubReconstructor.restoreScopedReadWriteMount(
          scopedESPMount,
          identifier: layout.efi.identifier,
          inspector: dependencies.stage3DiskInspector
        )
        let (iconBytes, iconDigestRaw) = try payloadZIP.verifyMatchingFile(
          memberPath: fullMetadata.icon,
          onDiskURL: stubResult.volumeIconURL
        )
        let iconDigestHex = iconDigestRaw.map { String(format: "%02x", $0) }.joined()

        let installedEvidence = StubAndESPInstalledEvidence(
          apfsVGID: stubResult.volumeGroupUUID.uppercased(),
          efiPartition: layout.efi.uuid.lowercased(),
          planDigest: request.planDigest,
          populatedPartitions: [
            PopulatedPartitionEvidence(
              name: "EFI",
              partitionIdentifier: layout.efi.identifier,
              partitionUUID: layout.efi.uuid.lowercased(),
              partitionSizeBytes: layout.efi.sizeBytes,
              population: "esp",
              installedBytes: espTreeCheck.installedBytes,
              verification: PopulatedPartitionEvidence.copiedTreeVerification,
              contentSHA256: espTreeCheck.sha256Hex
            ),
            PopulatedPartitionEvidence(
              name: "Boot",
              partitionIdentifier: layout.boot.identifier,
              partitionUUID: layout.boot.uuid.lowercased(),
              partitionSizeBytes: layout.boot.sizeBytes,
              population: "boot.img",
              installedBytes: bootResult.installedBytes,
              verification: bootResult.verification,
              contentSHA256: bootResult.contentSHA256.lowercased()
            ),
            PopulatedPartitionEvidence(
              name: "Root",
              partitionIdentifier: layout.root.identifier,
              partitionUUID: layout.root.uuid.lowercased(),
              partitionSizeBytes: layout.root.sizeBytes,
              population: "root.img",
              installedBytes: rootResult.installedBytes,
              verification: rootResult.verification,
              contentSHA256: rootResult.contentSHA256.lowercased()
            ),
          ],
          startupVolumeIcon: StartupVolumeIconEvidence(
            member: fullMetadata.icon,
            installedBytes: iconBytes,
            contentSHA256: iconDigestHex,
            verification: StartupVolumeIconEvidence.expectedVerification
          ),
          systemVolume: stubResult.systemVolumeIdentifier
        )

        try journal.appendCheckpoint(
          planDigest: request.planDigest,
          identifier: "stub-and-esp-installed",
          phase: "stub_and_esp",
          evidenceData: try installedEvidence.canonicalJSONData()
        )
        journal.recordPerformance(
          phase: "install_stub_and_esp",
          seconds: Date().timeIntervalSince(start),
          outcome: "completed"
        )
        return ReconstructedStage3Target(
          systemVolumeIdentifier: stubResult.systemVolumeIdentifier,
          systemMountURL: stubResult.systemMountURL,
          volumeGroupUUID: stubResult.volumeGroupUUID.uppercased(),
          recoveryTarget: recoveryTarget
        )
      } catch {
        journal.recordPerformance(
          phase: "install_stub_and_esp",
          seconds: Date().timeIntervalSince(start),
          outcome: "failed"
        )
        throw error
      }
    }

    // MARK: - Stage 3: Startup Disk Bless & Step 2 Visibility

    private func runStage3Bless(
      target: ReconstructedStage3Target,
      authorization: MachineOwnerAuthorization,
      planDigest: String,
      journal: NativeStage1ExecutionJournal
    ) throws {
      let elapsedSeconds = try performStage3Bless(
        target: target,
        authorization: authorization,
        journal: journal
      )
      try commitStage3RecoveryHandoffCheckpoint(
        planDigest: planDigest,
        elapsedSeconds: elapsedSeconds,
        journal: journal
      )
    }

    private func performStage3Bless(
      target: ReconstructedStage3Target,
      authorization: MachineOwnerAuthorization,
      journal: NativeStage1ExecutionJournal
    ) throws -> TimeInterval {
      let start = Date()
      do {
        try dependencies.startupDiskBlesser.blessAndPrepareForStep2(
          systemVolumeIdentifier: target.systemVolumeIdentifier,
          systemMountURL: target.systemMountURL,
          recoveryTarget: target.recoveryTarget,
          authorization: authorization
        )
        return Date().timeIntervalSince(start)
      } catch {
        journal.recordPerformance(
          phase: "prepare_recovery_handoff",
          seconds: Date().timeIntervalSince(start),
          outcome: "failed"
        )
        throw error
      }
    }

    private func commitStage3RecoveryHandoffCheckpoint(
      planDigest: String,
      elapsedSeconds: TimeInterval,
      journal: NativeStage1ExecutionJournal
    ) throws {
      let handoffEvidence = RecoveryHandoffPreparedEvidence(
        planDigest: planDigest,
        outcome: "awaiting_recovery"
      )
      try journal.appendCheckpoint(
        planDigest: planDigest,
        identifier: "recovery-handoff-prepared",
        phase: "awaiting_recovery",
        evidenceData: try handoffEvidence.canonicalJSONData()
      )
      journal.recordPerformance(
        phase: "prepare_recovery_handoff",
        seconds: elapsedSeconds,
        outcome: "completed"
      )
    }

    // MARK: - Boot Object, Firmware Copy & Helpers

    private func buildFinalizedStage1BootObject(
      strategy: Stage1BootStrategy,
      package: ImportedEngineHandoffPackage,
      payloadZIP: PayloadZIPArchive,
      fullMetadata: NativeFullOSPackageMetadata,
      efiUUIDLowercase: String
    ) throws -> Data {
      switch strategy {
      case .confinedMachO(let selection):
        let templateBytes = try payloadZIP.readMemberData(
          at: selection.stage1Member, maximumBytes: 64 * 1_024 * 1_024)
        return try Stage1BootObjectBuilder.fillMachOStage1(
          image: templateBytes,
          espUUID: efiUUIDLowercase,
          stage2Path: AuraStage1Format.confinedStage2Path
        )
      case .standardMachO(let selection):
        let templateBytes = try payloadZIP.readMemberData(
          at: selection.stage1Member, maximumBytes: 64 * 1_024 * 1_024)
        return try Stage1BootObjectBuilder.fillMachOStage1(
          image: templateBytes,
          espUUID: efiUUIDLowercase,
          stage2Path: AuraStage1Format.standardStage2Path
        )
      case .commonAuroraRaw(let spec), .boardAuroraRaw(let spec):
        let rawBytes = try payloadZIP.readMemberData(
          at: spec.member, maximumBytes: 64 * 1_024 * 1_024)
        return try Stage1BootObjectBuilder.fillAuroraStage1(
          image: rawBytes,
          espUUID: efiUUIDLowercase,
          stage2Path: fullMetadata.nextObject,
          proxyWindowMs: spec.proxyWindowMs
        )
      case .legacyM1N1:
        let baseImage = try readLegacyM1N1BaseImage(from: package)
        return try Stage1BootObjectBuilder.buildLegacyM1N1BootObject(
          baseImage: baseImage,
          efiPartitionUUID: efiUUIDLowercase,
          nextObject: fullMetadata.nextObject
        )
      }
    }

    private func readLegacyM1N1BaseImage(from package: ImportedEngineHandoffPackage) throws -> Data
    {
      let candidates: Set<String> = ["./boot/m1n1.bin", "boot/m1n1.bin"]
      if let verifiedEngine = package.verifiedArtifactHandles?.engine {
        return try GzipTarMemberReader.readRegularMember(
          matching: candidates,
          from: verifiedEngine
        )
      }
      let fd = Darwin.open(package.engineURL.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
      guard fd >= 0 else {
        throw PayloadZIPArchiveError.ioFailed(operation: "open(engineURL)", errno: errno)
      }
      defer { Darwin.close(fd) }
      var st = stat()
      guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_size > 0 else {
        throw PayloadZIPArchiveError.invalidArchive("engine archive is not a regular file")
      }
      return try GzipTarMemberReader.readRegularMember(
        matching: candidates,
        fileDescriptor: fd,
        totalSizeBytes: UInt64(st.st_size)
      )
    }

    private func copyFirmwareOutputs(
      _ parsed: ParsedFirmwareArtifacts,
      toESPRoot espRoot: URL
    ) throws {
      let artifacts: [VerifiedOutputArtifact] =
        [
          parsed.firmwareTar,
          parsed.firmwareCPIO,
          parsed.manifestTxt,
          parsed.fallbackArchiveTarGz,
        ] + (parsed.optionalASMediaBinary.map { [$0] } ?? [])
      for artifact in artifacts {
        let source = artifact.relativePath.split(separator: "/").reduce(parsed.outputDirectoryURL) {
          $0.appendingPathComponent(String($1), isDirectory: false)
        }
        let data = try Data(contentsOf: source)
        let dest = artifact.relativePath.split(separator: "/").reduce(espRoot) {
          $0.appendingPathComponent(String($1), isDirectory: false)
        }
        try PayloadZIPArchive.ensureDirectoryHierarchy(
          at: dest.deletingLastPathComponent(), mode: 0o755)
        try writeAtomicPublicFile(data, to: dest, mode: 0o644, requirePOSIXMode: false)
      }
    }

    private func writeAtomicPublicFile(
      _ data: Data,
      to destinationURL: URL,
      mode: mode_t,
      requirePOSIXMode: Bool
    ) throws {
      let parent = destinationURL.deletingLastPathComponent()
      try PayloadZIPArchive.ensureDirectoryHierarchy(at: parent, mode: 0o755)
      let tmpURL = parent.appendingPathComponent(
        ".\(destinationURL.lastPathComponent).tmp.\(UUID().uuidString.lowercased())",
        isDirectory: false
      )
      let fd = Darwin.open(
        tmpURL.path,
        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
        mode
      )
      guard fd >= 0 else {
        throw NativeStage1JournalError.ioFailed(
          operation: "open(\(destinationURL.lastPathComponent))", errno: errno)
      }
      var committed = false
      defer {
        if !committed { _ = Darwin.unlink(tmpURL.path) }
      }
      do {
        if fchmod(fd, mode) != 0 {
          let err = errno
          if requirePOSIXMode || ![EPERM, ENOTSUP, EINVAL].contains(err) {
            throw NativeStage1JournalError.ioFailed(
              operation: "fchmod(\(destinationURL.lastPathComponent))", errno: err)
          }
        }
        try PayloadZIPArchive.writeAll(fd: fd, data: data)
        guard dependencies.fsyncFile(fd) == 0 else {
          throw NativeStage1JournalError.ioFailed(
            operation: "fsync(\(destinationURL.lastPathComponent))", errno: errno)
        }
        Darwin.close(fd)
      } catch {
        Darwin.close(fd)
        throw error
      }
      guard Darwin.rename(tmpURL.path, destinationURL.path) == 0 else {
        throw NativeStage1JournalError.ioFailed(
          operation: "rename(\(destinationURL.lastPathComponent))", errno: errno)
      }
      committed = true
      let dirFD = Darwin.open(parent.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      guard dirFD >= 0 else {
        throw NativeStage1JournalError.ioFailed(
          operation: "open(parent of \(destinationURL.lastPathComponent))", errno: errno)
      }
      defer { Darwin.close(dirFD) }
      if dependencies.fsyncFile(dirFD) != 0 {
        let err = errno
        if requirePOSIXMode || ![EINVAL, ENOTSUP].contains(err) {
          throw NativeStage1JournalError.ioFailed(
            operation: "fsync(parent of \(destinationURL.lastPathComponent))", errno: err)
        }
      }
    }

    private func buildFirmwareHostMetadata(
      hostFirmware: HostFirmwareProfile,
      fullMetadata: NativeFullOSPackageMetadata
    ) throws -> FirmwareHostMetadata {
      let deviceID = try hostFirmware.normalizedDeviceIdentifier()
      let required: [FirmwarePeripheralRequirement]
      let optional: [FirmwarePeripheralRequirement]
      if hostFirmware.deviceClass == "j700ap" {
        let neoSet: [FirmwarePeripheralRequirement] = [.radio, .touchID]
        required = neoSet.filter { fullMetadata.requiredNeoPeripherals.contains($0) }
        optional = neoSet.filter { !fullMetadata.requiredNeoPeripherals.contains($0) }
      } else {
        required = []
        optional = []
      }
      let metadata = FirmwareHostMetadata(
        deviceClass: hostFirmware.deviceClass,
        deviceIdentifier: deviceID,
        chipID: String(format: "0x%x", hostFirmware.chipID),
        macOSVersion: hostFirmware.macOSVersion,
        sfrVersion: hostFirmware.sfrRestoreVersion ?? "",
        requiredPeripherals: required,
        optionalPeripherals: optional
      )
      try FirmwareAcquisitionManifest.validateHostMetadata(metadata)
      return metadata
    }

    private func effectiveFirmwareCatalog(profile: ResolvedBoardHardwareProfile?) -> FirmwareCatalog
    {
      if let profile {
        return FirmwareCatalog.current.applying(profile)
      }
      return FirmwareCatalog.current
    }

    private func selectDefaultIPSW(
      catalog: FirmwareCatalog,
      host: HostFirmwareProfile,
      supportedFirmware: [String]
    ) throws -> FirmwareIPSWEntry {
      let (minver, available) = try catalog.availableIPSWs(
        host: host,
        supportedFirmware: supportedFirmware,
        expert: false
      )
      try catalog.requireAvailable(host: host, minver: minver, available: available)
      guard let selected = available.last else {
        throw FirmwareEligibilityError.noFittingFirmware
      }
      return selected
    }

    /// Selects the stub IPSW and nominal stub size for a resumed install whose
    /// APFS stub partition was already created at `apfs-target-prepared`.
    ///
    /// Keeps the normal default IPSW whenever its nominal stub size matches the
    /// prepared partition. When the default firmware policy shifted after Stage 1
    /// (for example, an M3 install started on 14.8.3 with a 2.5 GB stub under an
    /// older app or macOS version, then resumed on macOS 27.2 where the default
    /// is 27.2 with a 6 GB stub), keeps the highest eligible firmware whose
    /// nominal stub size matches the prepared partition. Fails closed with
    /// `preparedResumeMismatch` if no eligible firmware fits the prepared stub.
    private func selectResumeIPSW(
      catalog: FirmwareCatalog,
      host: HostFirmwareProfile,
      supportedFirmware: [String],
      preparedStubSizeBytes: UInt64
    ) throws -> (ipsw: FirmwareIPSWEntry, stubSizeBytes: UInt64) {
      let (_, defaultAvailable) = try catalog.availableIPSWs(
        host: host,
        supportedFirmware: supportedFirmware,
        expert: false,
        enforceDefaultPolicy: true
      )
      if let defaultSelected = defaultAvailable.last {
        let defaultStubSize = catalog.stubSizeBytes(
          forVersion: defaultSelected.version,
          chipID: host.chipID
        )
        let defaultTolerance = try NativeTargetPartitioner.stubSizeToleranceRange(
          for: defaultStubSize
        )
        if defaultTolerance.contains(preparedStubSizeBytes) {
          return (defaultSelected, defaultStubSize)
        }
      }

      let (relaxedMinver, relaxedAvailable) = try catalog.availableIPSWs(
        host: host,
        supportedFirmware: supportedFirmware,
        expert: false,
        enforceDefaultPolicy: false
      )
      let matchingAvailable = try relaxedAvailable.filter { entry in
        let nominal = catalog.stubSizeBytes(forVersion: entry.version, chipID: host.chipID)
        return try NativeTargetPartitioner.stubSizeToleranceRange(for: nominal).contains(
          preparedStubSizeBytes)
      }
      if let matched = matchingAvailable.last {
        let matchedStubSize = catalog.stubSizeBytes(
          forVersion: matched.version,
          chipID: host.chipID
        )
        return (matched, matchedStubSize)
      }

      if defaultAvailable.isEmpty {
        let matchingMinver = try relaxedMinver.filter { entry in
          let nominal = catalog.stubSizeBytes(forVersion: entry.version, chipID: host.chipID)
          return try NativeTargetPartitioner.stubSizeToleranceRange(for: nominal).contains(
            preparedStubSizeBytes)
        }
        if !matchingMinver.isEmpty {
          try catalog.requireAvailable(host: host, minver: matchingMinver, available: [])
        }
      }

      throw NativeStage1JournalError.preparedResumeMismatch(
        "prepared APFS stub partition (\(preparedStubSizeBytes) bytes) does not fit any eligible firmware"
      )
    }

    private struct PlanEnvelope<P: Encodable>: Encodable {
      let payload: P
      let schemaVersion: Int
      let sequence: Int
      let type: String
      enum CodingKeys: String, CodingKey {
        case payload
        case schemaVersion = "schema_version"
        case sequence
        case type
      }
    }

    private func admitFreshPlan(
      planner: NativeInstallPlanner,
      inspection: EngineInspectionMessage,
      inventory: EngineInventoryMessage,
      request: HelperExecutionRequest,
      identity: HelperExecutionIdentity
    ) throws -> EnginePlanMessage {
      guard inventory.systemStoreIdentifier == request.storeIdentifier else {
        throw NativePlanningError.invalidPlanRequest("system store changed")
      }
      guard inventory.layoutDigest == request.layoutDigest else {
        throw NativePlanningError.invalidPlanRequest("layout digest mismatch")
      }
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
      encoder.keyEncodingStrategy = .convertToSnakeCase
      var inspectionTranscript = Data()
      var line1 = try encoder.encode(
        PlanEnvelope(payload: inspection, schemaVersion: 1, sequence: 1, type: "inspection"))
      line1.append(0x0A)
      var line2 = try encoder.encode(
        PlanEnvelope(payload: inventory, schemaVersion: 1, sequence: 2, type: "inventory"))
      line2.append(0x0A)
      inspectionTranscript.append(line1)
      inspectionTranscript.append(line2)

      let validatedInspection = try AppleInstallerTrustCore().validateEngineTranscript(
        inspectionTranscript)
      guard let validatedInventory = validatedInspection.inventory else {
        throw NativePlanningError.invalidPlanRequest("inventory is required")
      }
      let matchingCandidates = validatedInventory.candidates.filter {
        $0.kind == request.candidateKind && $0.sourceIdentifier == request.sourceIdentifier
      }
      guard matchingCandidates.count == 1, let matchedCandidate = matchingCandidates.first else {
        throw NativePlanningError.invalidPlanRequest("candidate unavailable in inventory")
      }

      let planRequest: PinnedAsahiPlanRequest
      do {
        planRequest = try PinnedAsahiPlanRequest(
          inventory: validatedInventory,
          candidate: matchedCandidate,
          requestedLengthBytes: request.lengthBytes
        )
      } catch PinnedAsahiPlanningError.invalidRequestedLength {
        throw NativePlanningError.invalidPlanRequest("requested extent is too small")
      }
      let planIdentity = try PinnedAsahiPlanIdentity(
        engineVersion: request.engineVersion,
        engineDigest: identity.engineDigest,
        metadataDigest: identity.metadataDigest,
        payloadDigest: identity.payloadDigest,
        repairManifestDigest: identity.repairManifestDigest
      )

      let planTranscript = try planner.plan(
        inspectionTranscript: inspectionTranscript,
        request: planRequest,
        identity: planIdentity,
        deviceIdentifier: request.deviceIdentifier
      )
      let validated = try AppleInstallerTrustCore().validateEngineTranscript(planTranscript)
      guard let validatedPlan = validated.plan else {
        throw NativeStage1JournalError.planIntegrity("planner emitted no plan record")
      }
      guard validatedPlan.planDigest == request.planDigest,
        validatedPlan.offsetBytes == request.offsetBytes,
        validatedPlan.lengthBytes == request.lengthBytes,
        validatedPlan.storeIdentifier == request.storeIdentifier,
        validatedPlan.layoutDigest == request.layoutDigest
      else {
        throw NativeStage1JournalError.planIntegrity("plan digest mismatch")
      }
      return EnginePlanMessage(
        planDigest: validatedPlan.planDigest,
        deviceIdentifier: validatedPlan.deviceIdentifier,
        storeIdentifier: validatedPlan.storeIdentifier,
        layoutDigest: validatedPlan.layoutDigest,
        candidateKind: validatedPlan.candidateKind,
        sourceIdentifier: validatedPlan.sourceIdentifier,
        offsetBytes: validatedPlan.offsetBytes,
        lengthBytes: validatedPlan.lengthBytes,
        engineVersion: validatedPlan.engineVersion,
        engineDigest: validatedPlan.engineDigest,
        metadataDigest: validatedPlan.metadataDigest,
        payloadDigest: validatedPlan.payloadDigest,
        repairManifestDigest: validatedPlan.repairManifestDigest,
        requiredHumanSteps: validatedPlan.requiredHumanSteps
      )
    }

    private func buildTargetPartitionPlan(
      request: HelperExecutionRequest,
      recordedInventory: EngineInventoryMessage,
      stubSizeBytes: UInt64,
      fullMetadata: NativeFullOSPackageMetadata
    ) throws -> TargetPartitionPlan {
      let candidateKind: TargetPartitionCandidateKind
      switch request.candidateKind {
      case "free":
        candidateKind = .free(afterIdentifier: request.sourceIdentifier)
      case "resize":
        guard
          let match = recordedInventory.candidates.first(where: {
            $0.kind == "resize" && $0.sourceIdentifier == request.sourceIdentifier
          })
        else {
          throw NativePlanningError.invalidPlanRequest("candidate unavailable in inventory")
        }
        candidateKind = .resize(
          sourceIdentifier: request.sourceIdentifier,
          minimumContainerBytes: match.minimumContainerBytes
        )
      default:
        throw NativeStage1JournalError.planIntegrity("unsupported native candidate kind")
      }
      return TargetPartitionPlan(
        planDigest: request.planDigest,
        storeIdentifier: request.storeIdentifier,
        candidateKind: candidateKind,
        offsetBytes: request.offsetBytes,
        lengthBytes: request.lengthBytes,
        stubSizeBytes: stubSizeBytes,
        osName: fullMetadata.defaultOSName,
        osPartitions: fullMetadata.toOSPartitionSpecs()
      )
    }

    private func verifyCompletedCheckpoints(
      _ journal: NativeStage1ExecutionJournal,
      expectedPlanDigest: String
    ) throws {
      guard journal.plan?.planDigest == expectedPlanDigest else {
        throw NativeStage1JournalError.planIntegrity("journal plan does not match admitted plan")
      }
      for id in ["apfs-target-prepared", "stub-and-esp-installed", "recovery-handoff-prepared"] {
        _ = try journal.readVerifiedEvidence(for: id)
      }
    }

    private func verifyCompletedJournal(
      _ journal: NativeStage1ExecutionJournal,
      expectedPlanDigest: String
    ) throws {
      try verifyCompletedCheckpoints(journal, expectedPlanDigest: expectedPlanDigest)
      guard journal.completionOutcome == "awaiting_recovery" else {
        throw NativeStage1JournalError.corruptJournal("unexpected stage-1 completion")
      }
    }

    private func loadControlDocuments(
      for package: ImportedEngineHandoffPackage
    ) throws -> (HelperExecutionRequest, HelperExecutionIdentity) {
      let decoder = JSONDecoder()
      let request: HelperExecutionRequest
      if let parsed = package.parsedRequest {
        request = parsed
      } else {
        let data = try Data(contentsOf: package.requestURL)
        request = try decoder.decode(HelperExecutionRequest.self, from: data)
      }
      let identity: HelperExecutionIdentity
      if let parsed = package.parsedIdentity {
        identity = parsed
      } else {
        let data = try Data(contentsOf: package.identityURL)
        identity = try decoder.decode(HelperExecutionIdentity.self, from: data)
      }
      return (request, identity)
    }

    private func loadFullOSMetadata(
      from package: ImportedEngineHandoffPackage
    ) throws -> NativeFullOSPackageMetadata {
      let data: Data
      if let handle = package.verifiedArtifactHandles?.metadata {
        try PayloadZIPArchive.verifyDescriptor(
          fd: handle.fileHandle.fileDescriptor,
          expectedSize: handle.sizeBytes,
          expectedDeviceID: handle.deviceID,
          expectedInode: handle.inode
        )
        guard handle.sizeBytes <= UInt64(NativeFullOSPackageMetadata.maximumMetadataBytes) else {
          throw PayloadZIPArchiveError.invalidMetadata("metadata exceeds limit")
        }
        data = try PayloadZIPArchive.preadExact(
          fd: handle.fileHandle.fileDescriptor,
          offset: 0,
          length: Int(handle.sizeBytes)
        )
      } else {
        data = try Data(contentsOf: package.metadataURL)
      }
      return try NativeFullOSPackageMetadata.parse(from: data)
    }

    private func openPayloadZIP(
      from package: ImportedEngineHandoffPackage
    ) throws -> PayloadZIPArchive {
      if let handle = package.verifiedArtifactHandles?.payload {
        return try PayloadZIPArchive(verifiedHandle: handle)
      }
      let fh = try FileHandle(forReadingFrom: package.payloadURL)
      var st = stat()
      guard fstat(fh.fileDescriptor, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_size > 0
      else {
        try? fh.close()
        throw PayloadZIPArchiveError.invalidArchive("payload is not a regular file")
      }
      let digestString =
        package.verifiedArtifacts?.payload.digest
        ?? package.parsedIdentity?.payloadDigest
        ?? ""
      guard let digest = SHA256Digest(rawValue: digestString) else {
        try? fh.close()
        throw PayloadZIPArchiveError.artifactIdentityMismatch("missing verified payload digest")
      }
      return try PayloadZIPArchive(
        fileHandle: fh,
        fileName: package.payloadURL.lastPathComponent,
        totalSizeBytes: UInt64(st.st_size),
        containerSHA256: digest,
        expectedDeviceID: st.st_dev,
        expectedInode: st.st_ino
      )
    }

    // MARK: - Error Classification & Redaction

    private func buildFailureError(
      error: any Error,
      journal: NativeStage1ExecutionJournal?,
      authorization: MachineOwnerAuthorization,
      request: HelperExecutionRequest,
      rollbackOutcome: JournalRollbackOutcome?
    ) -> PinnedAsahiEngineExecutionError {
      // Strictly derive `diskUnchanged` from the on-disk journal AND rollback outcome
      // (deliberately conservative when a rollback left the parent directory unflushed).
      let diskUnchanged: Bool
      if rollbackOutcome == .notRolledBack || rollbackOutcome == .rolledBackUnflushedDirectory {
        diskUnchanged = false
      } else {
        diskUnchanged = journal?.provesNoMutationOnDisk() ?? false
      }

      let rawDetail = String(describing: error)
      let extraNote =
        rollbackOutcome == .rolledBackUnflushedDirectory
        ? "\nrollback: journal replaced on disk but parent directory fsync failed" : ""
      let secrets = authorization.password.isEmpty ? [] : [authorization.password]
      let redactedTail = EngineStandardErrorRedactor.redact(
        Data((rawDetail + extraNote).utf8),
        truncated: false,
        secrets: secrets
      )

      let (reason, rawSummary) = classifyFailure(error)
      let redactedSummary = EngineStandardErrorRedactor.summary(from: rawSummary, secrets: secrets)
      return .engineFailed(
        EngineFailureReport(
          notice: EngineFailureNotice(
            reason: reason,
            exitStatus: 1,
            diskUnchanged: diskUnchanged,
            summary: redactedSummary
          ),
          redactedStandardErrorTail: redactedTail,
          redactedStandardOutputTail: ""
        )
      )
    }

    /// Maps native Swift errors onto the exact `EngineFailureReason` taxonomy,
    /// reusing `NativeInstallPlanner.engineFailureNotice(for:)` while preserving
    /// journal-derived `diskUnchanged` independently.
    func classifyFailure(_ error: any Error) -> (reason: EngineFailureReason, summary: String) {
      if let plannerNotice = NativeInstallPlanner.engineFailureNotice(for: error) {
        return (plannerNotice.reason, plannerNotice.summary)
      }
      if let planningError = error as? NativePlanningError {
        switch planningError {
        case .unsupportedDevice:
          return (
            .deviceUnsupported,
            "omarchy_execution.ExecutionAdmissionError: device is explicitly unsupported"
          )
        case .trappedMacOSContainer:
          return (
            .inconsistentMacOSResizeMetrics,
            "omarchy_planner.PlanningError: inconsistent macOS resize metrics"
          )
        case .invalidPlanRequest(let message):
          switch message {
          case "requested extent is too small", "requested extent exceeds candidate",
            "container has no shrinkable space":
            return (.approvedSpaceChanged, "omarchy_execution.ExecutionAdmissionError: \(message)")
          case "layout digest mismatch", "candidate unavailable in inventory",
            "system store changed":
            return (.diskLayoutChanged, "omarchy_execution.ExecutionAdmissionError: \(message)")
          default:
            return (.planIntegrity, "omarchy_execution.ExecutionAdmissionError: \(message)")
          }
        default:
          return (.unclassified, "NativePlanningError: \(planningError)")
        }
      }
      if let partError = error as? TargetPartitioningError {
        switch partError {
        case .trappedAPFSContainer:
          return (
            .inconsistentMacOSResizeMetrics,
            "omarchy_planner.PlanningError: inconsistent macOS resize metrics"
          )
        case .resizeWouldCrossLiveMinimum, .resizeWouldCrossPlanMinimum, .approvedExtentTooSmall:
          return (
            .approvedSpaceChanged,
            "omarchy_asahi.AsahiAdapterError: approved extent changed"
          )
        case .geometryDriftBeforeMutation, .resizeContainerSizeDrift,
          .approvedSourceGeometryChanged, .freeExtentMissingOrAmbiguous,
          .sourcePartitionMissingOrAmbiguous:
          return (
            .diskLayoutChanged,
            "omarchy_asahi.AsahiAdapterError: disk layout changed"
          )
        default:
          return (.unclassified, "TargetPartitioningError: \(partError)")
        }
      }
      if let journalError = error as? NativeStage1JournalError {
        switch journalError {
        case .preparedResumeMismatch(let detail):
          return (.preparedResumeMismatch, "omarchy_asahi.AsahiAdapterError: \(detail)")
        case .planIntegrity(let detail), .retryNotEligible(let detail):
          return (.planIntegrity, "omarchy_execution.ExecutionAdmissionError: \(detail)")
        default:
          return (.unclassified, "NativeStage1JournalError: \(journalError)")
        }
      }
      if let adapterError = error as? NativeStage1LiveAdapterError {
        switch adapterError {
        case .commandFailed(_, let detail):
          return (.unclassified, detail)
        case .diskUnavailable(let detail), .partitionNotFound(let detail),
          .invalidResizeLimits(let detail), .startupSelectionUnverified(let detail),
          .neoRangeRecipeInvalid(let detail), .espVerificationFailed(let detail),
          .reconstructionFailed(let detail), .mountFailed(let detail):
          return (.unclassified, detail)
        case .blessFailed(let status):
          return (.unclassified, "bless exited with status \(status)")
        }
      }
      return (.unclassified, String(describing: error))
    }
  }
#endif
