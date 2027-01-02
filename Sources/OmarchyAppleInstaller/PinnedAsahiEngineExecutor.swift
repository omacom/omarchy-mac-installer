#if os(macOS)
  import CryptoKit
  import Darwin
  import Foundation

  public enum PinnedAsahiEngineExecutionError:
    Error, Equatable, Sendable
  {
    case privilegeRequired
    case invalidArchiveIdentity
    case unsafeArchive
    case archiveSizeMismatch
    case archiveDigestMismatch
    case unsafeArchiveEntry
    case extractionFailed(Int32)
    case invalidBundle
    case launchFailed
    /// The engine exited non-zero. The report's notice is the only part that
    /// may leave the privileged helper; the redacted stderr and stdout tails
    /// stay in its root-only diagnostics.
    case engineFailed(EngineFailureReport)
    case recoveryAuthorizationFailed
    case unsafeTranscript
    /// The package carries no decoder, or this helper knows no requirement
    /// for one (see RestoreImageHelper.requirement(environment:)).
    case restoreImageUnavailable
    /// The decoder's signature does not satisfy the requirement.
    case restoreImageRejected
    case recoveryTemplateRejected
    case recoveryTemplateUnsupported
  }

  public struct PinnedAsahiEngineArchive: Equatable, Sendable {
    public let fileURL: URL
    public let expectedDigest: String
    public let expectedSizeBytes: UInt64

    public init(
      fileURL: URL,
      expectedDigest: String,
      expectedSizeBytes: UInt64
    ) throws {
      guard fileURL.isFileURL,
        SHA256Digest(rawValue: expectedDigest) != nil,
        expectedSizeBytes > 0,
        expectedSizeBytes <= UInt64(PinnedAsahiEngineExecutor.maximumArchiveBytes)
      else {
        throw PinnedAsahiEngineExecutionError.invalidArchiveIdentity
      }
      self.fileURL = fileURL
      self.expectedDigest = expectedDigest
      self.expectedSizeBytes = expectedSizeBytes
    }
  }

  public struct PinnedAsahiEngineExecutor:
    ImportedEngineHandoffExecuting, Sendable
  {
    public static let maximumArchiveBytes: Int64 = 67_108_864
    public static let maximumTranscriptBytes: Int64 = 8_388_608

    private let effectiveUserID: @Sendable () -> uid_t
    private let expectedFileOwnerID: @Sendable () -> uid_t
    private let extractionOptions: [String]
    private let restoreImageRequirement: String?
    private let verifyRestoreImage: @Sendable (URL, String) throws -> Void
    private let prepareRecoveryTemplate:
      @Sendable (ImportedEngineHandoffPackage) throws -> PreparedNativeRecoveryTemplate
    private let onExecutionAttempt: (@Sendable () -> Void)?
    private let onArchiveExtractionAttempt: (@Sendable (URL) -> Void)?
    private let onPythonProcessLaunchAttempt: (@Sendable (URL) -> Void)?

    /// `restoreImageRequirement` is the code requirement an install's decoder
    /// must satisfy; by default the one this process's launchd job implies.
    public init(
      restoreImageRequirement: String? = RestoreImageHelper.requirement(
        environment: ProcessInfo.processInfo.environment
      )
    ) {
      effectiveUserID = { geteuid() }
      expectedFileOwnerID = { geteuid() }
      extractionOptions = []
      self.restoreImageRequirement = restoreImageRequirement
      verifyRestoreImage = { try RestoreImageHelper.verify($0, requirement: $1) }
      prepareRecoveryTemplate = { try NativeRecoveryTemplate.prepare(package: $0) }
      onExecutionAttempt = nil
      onArchiveExtractionAttempt = nil
      onPythonProcessLaunchAttempt = nil
    }

    init(
      effectiveUserID: @escaping @Sendable () -> uid_t,
      expectedFileOwnerID: @escaping @Sendable () -> uid_t = { geteuid() },
      extractionOptions: [String] = [],
      restoreImageRequirement: String? = nil,
      verifyRestoreImage: @escaping @Sendable (URL, String) throws -> Void = {
        try RestoreImageHelper.verify($0, requirement: $1)
      },
      prepareRecoveryTemplate:
        @escaping @Sendable (ImportedEngineHandoffPackage) throws -> PreparedNativeRecoveryTemplate =
        {
          try NativeRecoveryTemplate.prepare(package: $0)
        },
      onExecutionAttempt: (@Sendable () -> Void)? = nil,
      onArchiveExtractionAttempt: (@Sendable (URL) -> Void)? = nil,
      onPythonProcessLaunchAttempt: (@Sendable (URL) -> Void)? = nil
    ) {
      self.effectiveUserID = effectiveUserID
      self.expectedFileOwnerID = expectedFileOwnerID
      self.extractionOptions = extractionOptions
      self.restoreImageRequirement = restoreImageRequirement
      self.verifyRestoreImage = verifyRestoreImage
      self.prepareRecoveryTemplate = prepareRecoveryTemplate
      self.onExecutionAttempt = onExecutionAttempt
      self.onArchiveExtractionAttempt = onArchiveExtractionAttempt
      self.onPythonProcessLaunchAttempt = onPythonProcessLaunchAttempt
    }

    public func execute(
      _ package: ImportedEngineHandoffPackage,
      authorization: MachineOwnerAuthorization,
      operation: EngineHandoffOperation = .install
    ) async throws -> Data {
      onExecutionAttempt?()
      guard effectiveUserID() == 0 else {
        throw PinnedAsahiEngineExecutionError.privilegeRequired
      }
      if let verifiedHandles = package.verifiedArtifactHandles {
        try verifyArtifactContinuity(verifiedHandles, package: package)
      }
      // The decoder runs as root, so only the root-only imported copy whose
      // signature satisfies this helper's own requirement is handed on.
      guard let restoreImageRequirement, let restoreImage = package.restoreImageURL else {
        throw PinnedAsahiEngineExecutionError.restoreImageUnavailable
      }
      do {
        try verifyRestoreImage(restoreImage, restoreImageRequirement)
      } catch {
        throw PinnedAsahiEngineExecutionError.restoreImageRejected
      }
      let recovery: PreparedNativeRecoveryTemplate?
      do {
        if try NativeRecoveryTemplate.imageNeedsTemplate(metadataURL: package.metadataURL),
          package.recoveryTemplateURL != nil
        {
          recovery = try prepareRecoveryTemplate(package)
        } else {
          recovery = nil
        }
      } catch {
        throw PinnedAsahiEngineExecutionError.recoveryTemplateRejected
      }
      defer { recovery?.remove() }
      let journal = try preparePersistentJournal(for: package)
      var environment = installEnvironment(
        package: package,
        authorization: authorization,
        operation: operation
      )
      if let recovery { environment.merge(recovery.environment) { _, new in new } }
      environment[RestoreImageHelper.pathEnvironmentVariable] = restoreImage.path
      environment[RestoreImageHelper.requirementEnvironmentVariable] = restoreImageRequirement
      return try run(
        archive: package.engineURL,
        verifiedArchiveHandle: package.verifiedArtifactHandles?.engine,
        executionParent: package.packageURL.deletingLastPathComponent(),
        journal: journal,
        additionalEnvironment: environment,
        standardInput: authorization.password + Data([10]),
        secrets: [authorization.password],
        retryIdentity: RecoveryRetryIdentity(package: package)
      )
    }

    public func inspect(
      _ archive: PinnedAsahiEngineArchive,
      repairManifestURL: URL? = nil,
      in scratchDirectory: URL
    ) async throws -> Data {
      try validateJournalDirectory(scratchDirectory)
      return try run(
        archive: archive.fileURL,
        expectedDigest: archive.expectedDigest,
        expectedSizeBytes: archive.expectedSizeBytes,
        executionParent: scratchDirectory,
        journal: nil,
        additionalEnvironment: repairEnvironment(
          mode: "inspect",
          repairManifestURL: repairManifestURL
        )
      )
    }

    public func plan(
      _ archive: PinnedAsahiEngineArchive,
      request: PinnedAsahiPlanRequest,
      identity: PinnedAsahiPlanIdentity,
      repairManifestURL: URL? = nil,
      in scratchDirectory: URL
    ) async throws -> Data {
      try validateJournalDirectory(scratchDirectory)
      let inputDirectory = scratchDirectory.appendingPathComponent(
        "engine-plan-input-\(UUID().uuidString.lowercased())",
        isDirectory: true
      )
      try FileManager.default.createDirectory(
        at: inputDirectory,
        withIntermediateDirectories: false,
        attributes: [.posixPermissions: 0o700]
      )
      defer { try? FileManager.default.removeItem(at: inputDirectory) }

      let requestURL = inputDirectory.appendingPathComponent("request.json")
      let identityURL = inputDirectory.appendingPathComponent("identity.json")
      try writePrivateJSON(request, to: requestURL)
      try writePrivateJSON(identity, to: identityURL)
      return try run(
        archive: archive.fileURL,
        expectedDigest: archive.expectedDigest,
        expectedSizeBytes: archive.expectedSizeBytes,
        executionParent: scratchDirectory,
        journal: nil,
        additionalEnvironment: repairEnvironment(
          mode: "plan",
          repairManifestURL: repairManifestURL,
          additional: [
            "OMARCHY_ENGINE_MODE": "plan",
            "OMARCHY_ENGINE_REQUEST": requestURL.path,
            "OMARCHY_ENGINE_IDENTITY": identityURL.path,
          ]
        )
      )
    }

    private func run(
      archive: URL,
      verifiedArchiveHandle: VerifiedImportedArtifactHandle? = nil,
      expectedDigest: String? = nil,
      expectedSizeBytes: UInt64? = nil,
      executionParent: URL,
      journal: URL?,
      additionalEnvironment: [String: String],
      standardInput: Data? = nil,
      secrets: [Data] = [],
      retryIdentity: RecoveryRetryIdentity? = nil
    ) throws -> Data {
      try validateArchive(
        archive,
        verifiedHandle: verifiedArchiveHandle,
        expectedDigest: expectedDigest,
        expectedSizeBytes: expectedSizeBytes
      )

      let executionRoot =
        executionParent
        .appendingPathComponent(
          "engine-execution-\(UUID().uuidString.lowercased())",
          isDirectory: true
        )
      onArchiveExtractionAttempt?(archive)
      try FileManager.default.createDirectory(
        at: executionRoot,
        withIntermediateDirectories: false,
        attributes: [.posixPermissions: 0o700]
      )
      defer { try? FileManager.default.removeItem(at: executionRoot) }

      let bundle = executionRoot.appendingPathComponent(
        "bundle",
        isDirectory: true
      )
      try FileManager.default.createDirectory(
        at: bundle,
        withIntermediateDirectories: false,
        attributes: [.posixPermissions: 0o700]
      )
      try validateArchiveEntries(archive, verifiedHandle: verifiedArchiveHandle)
      try extract(archive, verifiedHandle: verifiedArchiveHandle, into: bundle)
      try validateExtractedBundle(bundle)
      if additionalEnvironment["OMARCHY_RECOVERY_APP"] != nil {
        do {
          let capabilities = bundle.appendingPathComponent("engine-capabilities.json")
          try requireRegularFile(capabilities, executable: false)
          guard
            let values = try JSONSerialization.jsonObject(with: Data(contentsOf: capabilities))
              as? [String: Any],
            values["schema"] as? Int == 1,
            values["nativeRecoveryInput"] as? String == "helper-template-v1"
          else { throw PinnedAsahiEngineExecutionError.recoveryTemplateUnsupported }
        } catch {
          throw PinnedAsahiEngineExecutionError.recoveryTemplateUnsupported
        }
      }

      let transcriptURL =
        journal
        ?? executionRoot.appendingPathComponent(
          "transcript.jsonl",
          isDirectory: false
        )
      let process = Process()
      process.executableURL = Self.pythonURL(in: bundle)
      process.arguments = [bundle.appendingPathComponent("main.py").path]
      process.environment = environment(
        bundle: bundle,
        executionRoot: executionRoot,
        journal: transcriptURL,
        additional: additionalEnvironment
      )
      process.environment?["OMARCHY_PERFORMANCE_LOG"] = transcriptURL.path + ".performance.jsonl"
      process.currentDirectoryURL = bundle
      let inputPipe = standardInput == nil ? nil : Pipe()
      process.standardInput = inputPipe ?? FileHandle.nullDevice
      // Both stdout and stderr are drained concurrently into bounded tails so
      // a chatty engine can neither block on a full pipe nor grow the helper's
      // memory, and upstream `p_error()` messages on stdout are never lost.
      let outputPipe = Pipe()
      let errorPipe = Pipe()
      process.standardOutput = outputPipe
      process.standardError = errorPipe
      let outputCollector = BoundedStandardErrorCollector(
        label: InstallerProductIdentity.appIdentifier + ".engine-stdout"
      )
      let errorCollector = BoundedStandardErrorCollector()
      do {
        try outputCollector.start(reading: outputPipe.fileHandleForReading)
        try errorCollector.start(reading: errorPipe.fileHandleForReading)
      } catch {
        outputCollector.cancel()
        errorCollector.cancel()
        throw PinnedAsahiEngineExecutionError.launchFailed
      }
      // Every exit from here, including a failed stdin write, stops both readers.
      defer {
        outputCollector.cancel()
        errorCollector.cancel()
      }
      do {
        if let executableURL = process.executableURL {
          onPythonProcessLaunchAttempt?(executableURL)
        }
        try process.run()
        try? outputPipe.fileHandleForWriting.close()
        try? errorPipe.fileHandleForWriting.close()
        if let standardInput, let inputPipe {
          try inputPipe.fileHandleForWriting.write(contentsOf: standardInput)
          try inputPipe.fileHandleForWriting.close()
        }
        process.waitUntilExit()
      } catch {
        throw PinnedAsahiEngineExecutionError.launchFailed
      }
      let drainDeadline = DispatchTime.now() + 5
      let capturedOutput = outputCollector.finish(timeout: drainDeadline)
      let capturedError = errorCollector.finish(timeout: drainDeadline)
      guard process.terminationReason == .exit,
        process.terminationStatus == 0
      else {
        if let journal, let retryIdentity,
          isRecoveryAuthorizationRetryEligible(
            journal: journal,
            identity: retryIdentity
          )
        {
          throw PinnedAsahiEngineExecutionError
            .recoveryAuthorizationFailed
        }
        throw PinnedAsahiEngineExecutionError.engineFailed(
          failureReport(
            standardError: capturedError,
            standardOutput: capturedOutput,
            secrets: secrets,
            exitStatus: process.terminationStatus,
            journal: journal
          )
        )
      }
      return try readTranscript(transcriptURL)
    }

    private func failureReport(
      standardError: (data: Data, truncated: Bool),
      standardOutput: (data: Data, truncated: Bool),
      secrets: [Data],
      exitStatus: Int32,
      journal: URL?
    ) -> EngineFailureReport {
      let redactedStderr = EngineStandardErrorRedactor.redact(
        standardError.data,
        truncated: standardError.truncated,
        secrets: secrets
      )
      let redactedStdout = EngineStandardErrorRedactor.redact(
        standardOutput.data,
        truncated: standardOutput.truncated,
        secrets: secrets
      )
      let final = EngineStandardErrorRedactor.finalException(in: redactedStderr)
      let classifiedReason =
        final.map {
          EngineFailureReason.classify(exception: $0.exception, message: $0.message)
        } ?? .unclassified
      let reason: EngineFailureReason
      let summary: String
      if classifiedReason != .unclassified, let final {
        reason = classifiedReason
        summary = EngineStandardErrorRedactor.summary(from: final.line, secrets: secrets)
      } else if let final,
        EngineFailureReason.isPythonResizeContainerBlocked69606(
          exception: final.exception,
          message: final.message,
          stderr: redactedStderr,
          stdout: redactedStdout
        )
      {
        reason = .apfsResizeBlocked
        summary = EngineFailureReason.apfsResizeBlockedCanonicalSummary
      } else if let final {
        reason = .unclassified
        summary = EngineStandardErrorRedactor.summary(from: final.line, secrets: secrets)
      } else if let upstreamSummary = EngineStandardErrorRedactor.upstreamStandardOutputSummary(
        in: redactedStdout
      ) {
        reason = .unclassified
        summary = EngineStandardErrorRedactor.summary(from: upstreamSummary, secrets: secrets)
      } else {
        reason = .unclassified
        summary = ""
      }
      return EngineFailureReport(
        notice: EngineFailureNotice(
          reason: reason,
          exitStatus: exitStatus,
          diskUnchanged: journal.map(journalProvesNoMutation) ?? false,
          summary: summary
        ),
        redactedStandardErrorTail: redactedStderr,
        redactedStandardOutputTail: redactedStdout
      )
    }

    /// True only when the persistent journal can be read in full and holds
    /// nothing but the read-only inspection, inventory and plan records.
    /// Every engine mutation stage appends its start event before touching
    /// the disk, so the absence of event, checkpoint and completion records
    /// proves no mutation began. Anything unreadable or unexpected makes no
    /// claim.
    func journalProvesNoMutation(_ journal: URL) -> Bool {
      let descriptor = Darwin.open(
        journal.path,
        O_RDONLY | O_CLOEXEC | O_NOFOLLOW
      )
      guard descriptor >= 0 else { return false }
      defer { Darwin.close(descriptor) }
      var status = stat()
      guard fstat(descriptor, &status) == 0,
        (status.st_mode & S_IFMT) == S_IFREG,
        status.st_mode & 0o077 == 0,
        status.st_uid == expectedFileOwnerID(),
        status.st_size >= 0,
        status.st_size <= Self.maximumTranscriptBytes
      else {
        return false
      }
      if status.st_size == 0 { return true }
      let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: false)
      guard let data = try? handle.readToEnd(),
        data.count == Int(status.st_size),
        data.last == 0x0A
      else {
        return false
      }
      let readOnlyRecords: Set<String> = ["inspection", "inventory", "plan"]
      for line in data.split(separator: 0x0A, omittingEmptySubsequences: true) {
        guard
          let object = try? JSONSerialization.jsonObject(with: Data(line)),
          let record = object as? [String: Any],
          let type = record["type"] as? String,
          readOnlyRecords.contains(type)
        else {
          return false
        }
      }
      return true
    }

    private func isRecoveryAuthorizationRetryEligible(
      journal: URL,
      identity: RecoveryRetryIdentity
    ) -> Bool {
      guard let transcript = try? readTranscript(journal) else {
        return false
      }
      var evidence = [String: Data]()
      for identifier in [
        "apfs-target-prepared",
        "stub-and-esp-installed",
      ] {
        guard
          let value = try? readCheckpointEvidence(
            journal: journal,
            identifier: identifier
          )
        else {
          return false
        }
        evidence[identifier] = value
      }
      return RecoveryAuthorizationRetryCheckpoint.isEligible(
        transcript: transcript,
        planDigest: identity.planDigest,
        deviceIdentifier: identity.deviceIdentifier,
        storeIdentifier: identity.storeIdentifier,
        checkpointEvidence: evidence
      )
    }

    private func readCheckpointEvidence(
      journal: URL,
      identifier: String
    ) throws -> Data {
      let evidenceURL = URL(
        fileURLWithPath: "\(journal.path).\(identifier).evidence"
      )
      let descriptor = Darwin.open(
        evidenceURL.path,
        O_RDONLY | O_CLOEXEC | O_NOFOLLOW
      )
      guard descriptor >= 0 else {
        throw PinnedAsahiEngineExecutionError.unsafeTranscript
      }
      defer { Darwin.close(descriptor) }

      var status = stat()
      guard fstat(descriptor, &status) == 0,
        (status.st_mode & S_IFMT) == S_IFREG,
        status.st_mode & 0o077 == 0,
        status.st_uid == expectedFileOwnerID(),
        status.st_size > 0,
        status.st_size <= 1_048_576
      else {
        throw PinnedAsahiEngineExecutionError.unsafeTranscript
      }
      let handle = FileHandle(
        fileDescriptor: descriptor,
        closeOnDealloc: false
      )
      guard let data = try handle.readToEnd(),
        data.count == Int(status.st_size)
      else {
        throw PinnedAsahiEngineExecutionError.unsafeTranscript
      }
      return data
    }

    private func installEnvironment(
      package: ImportedEngineHandoffPackage,
      authorization: MachineOwnerAuthorization,
      operation: EngineHandoffOperation
    ) -> [String: String] {
      var environment = [
        "OMARCHY_ENGINE_MODE": operation.rawValue,
        "OMARCHY_ENGINE_REQUEST": package.requestURL.path,
        "OMARCHY_ENGINE_IDENTITY": package.identityURL.path,
        "OMARCHY_ENGINE_METADATA": package.metadataURL.path,
        "OMARCHY_ENGINE_PAYLOAD": package.payloadURL.path,
        "OMARCHY_ENGINE_BINDING_DIGEST": package.bindingDigest,
        "OMARCHY_ENGINE_PLAN_DIGEST": package.planDigest,
        "OMARCHY_MACHINE_OWNER": authorization.username,
        "DISTRO": "Omarchy",
        "OMARCHY_INSTALLER_NAME": InstallerProductIdentity.appName,
        "DISTRO_DOCS": "https://omarchy.org/manual/",
      ]
      if let repairManifestURL = package.repairManifestURL {
        environment["OMARCHY_ENGINE_REPAIR_MANIFEST"] =
          repairManifestURL.path
      }
      return environment
    }

    private func repairEnvironment(
      mode: String,
      repairManifestURL: URL?,
      additional: [String: String] = [:]
    ) -> [String: String] {
      var environment = additional
      environment["OMARCHY_ENGINE_MODE"] = mode
      if let repairManifestURL {
        environment["OMARCHY_ENGINE_REPAIR_MANIFEST"] =
          repairManifestURL.path
      }
      return environment
    }

    private func environment(
      bundle: URL,
      executionRoot: URL,
      journal: URL,
      additional: [String: String]
    ) -> [String: String] {
      var values = [
        "HOME": executionRoot.path,
        "TMPDIR": executionRoot.path,
        "PATH": [
          bundle.appendingPathComponent("bin").path,
          "/usr/bin",
          "/bin",
          "/usr/sbin",
          "/sbin",
        ].joined(separator: ":"),
        "LC_ALL": "C",
        "LANG": "C",
        "DYLD_LIBRARY_PATH": bundle.appendingPathComponent(
          "Frameworks/Python.framework/Versions/Current/lib"
        ).path,
        "DYLD_FRAMEWORK_PATH": bundle.appendingPathComponent(
          "Frameworks"
        ).path,
        "SSL_CERT_FILE": bundle.appendingPathComponent(
          "Frameworks/Python.framework/Versions/Current/etc/openssl/cert.pem"
        ).path,
        "OMARCHY_ENGINE_JOURNAL": journal.path,
      ]
      values.merge(additional) { _, new in new }
      return values
    }

    private func verifyArtifactContinuity(
      _ handles: VerifiedImportedArtifactHandles,
      package: ImportedEngineHandoffPackage
    ) throws {
      try verifySingleArtifactContinuity(handles.engine, expectedURL: package.engineURL)
      try verifySingleArtifactContinuity(handles.metadata, expectedURL: package.metadataURL)
      try verifySingleArtifactContinuity(handles.payload, expectedURL: package.payloadURL)
      guard let restoreImageURL = package.restoreImageURL else {
        throw PinnedAsahiEngineExecutionError.restoreImageUnavailable
      }
      try verifySingleArtifactContinuity(handles.restoreImage, expectedURL: restoreImageURL)
      if let repairHandle = handles.repairManifest {
        guard let repairURL = package.repairManifestURL else {
          throw PinnedAsahiEngineExecutionError.unsafeArchive
        }
        try verifySingleArtifactContinuity(repairHandle, expectedURL: repairURL)
      } else if package.repairManifestURL != nil {
        throw PinnedAsahiEngineExecutionError.unsafeArchive
      }
      if let recoveryHandle = handles.recoveryTemplate {
        guard let recoveryURL = package.recoveryTemplateURL else {
          throw PinnedAsahiEngineExecutionError.unsafeArchive
        }
        try verifySingleArtifactContinuity(recoveryHandle, expectedURL: recoveryURL)
      } else if package.recoveryTemplateURL != nil {
        throw PinnedAsahiEngineExecutionError.unsafeArchive
      }
    }

    private func verifySingleArtifactContinuity(
      _ handle: VerifiedImportedArtifactHandle,
      expectedURL: URL
    ) throws {
      guard handle.fileURL.standardizedFileURL == expectedURL.standardizedFileURL else {
        throw PinnedAsahiEngineExecutionError.unsafeArchive
      }
      let fd = handle.fileHandle.fileDescriptor
      guard fd >= 0 else {
        throw PinnedAsahiEngineExecutionError.unsafeArchive
      }
      let owner = expectedFileOwnerID()
      var fdStat = stat()
      guard fstat(fd, &fdStat) == 0,
        (fdStat.st_mode & S_IFMT) == S_IFREG,
        fdStat.st_dev == handle.deviceID,
        fdStat.st_ino == handle.inode,
        fdStat.st_uid == owner,
        fdStat.st_nlink == 1,
        fdStat.st_mode & 0o077 == 0,
        UInt64(fdStat.st_size) == handle.sizeBytes
      else {
        throw PinnedAsahiEngineExecutionError.unsafeArchive
      }
      var pathStat = stat()
      guard lstat(expectedURL.path, &pathStat) == 0,
        (pathStat.st_mode & S_IFMT) == S_IFREG,
        pathStat.st_dev == handle.deviceID,
        pathStat.st_ino == handle.inode,
        pathStat.st_uid == owner,
        pathStat.st_nlink == 1,
        pathStat.st_mode & 0o077 == 0,
        UInt64(pathStat.st_size) == handle.sizeBytes
      else {
        throw PinnedAsahiEngineExecutionError.unsafeArchive
      }
    }

    private func duplicatedRewoundHandle(
      for verifiedHandle: VerifiedImportedArtifactHandle,
      expectedURL: URL
    ) throws -> FileHandle {
      try verifySingleArtifactContinuity(verifiedHandle, expectedURL: expectedURL)
      let fd = verifiedHandle.fileHandle.fileDescriptor
      guard Darwin.lseek(fd, 0, SEEK_SET) == 0 else {
        throw PinnedAsahiEngineExecutionError.unsafeArchive
      }
      let duplicated = fcntl(fd, F_DUPFD_CLOEXEC, 0)
      guard duplicated >= 0 else {
        throw PinnedAsahiEngineExecutionError.launchFailed
      }
      return FileHandle(fileDescriptor: duplicated, closeOnDealloc: true)
    }

    private func validateArchive(
      _ archive: URL,
      verifiedHandle: VerifiedImportedArtifactHandle? = nil,
      expectedDigest: String?,
      expectedSizeBytes: UInt64?
    ) throws {
      if let verifiedHandle {
        try verifySingleArtifactContinuity(verifiedHandle, expectedURL: archive)
        guard verifiedHandle.sizeBytes > 0,
          verifiedHandle.sizeBytes <= Self.maximumArchiveBytes
        else {
          throw PinnedAsahiEngineExecutionError.unsafeArchive
        }
        if let expectedSizeBytes {
          guard verifiedHandle.sizeBytes == expectedSizeBytes else {
            throw PinnedAsahiEngineExecutionError.archiveSizeMismatch
          }
        }
        if let expectedDigest {
          guard verifiedHandle.digest == expectedDigest else {
            throw PinnedAsahiEngineExecutionError.archiveDigestMismatch
          }
        }
        return
      }

      let descriptor = Darwin.open(
        archive.path,
        O_RDONLY | O_CLOEXEC | O_NOFOLLOW
      )
      guard descriptor >= 0 else {
        throw PinnedAsahiEngineExecutionError.unsafeArchive
      }
      defer { Darwin.close(descriptor) }

      var status = stat()
      guard fstat(descriptor, &status) == 0,
        (status.st_mode & S_IFMT) == S_IFREG,
        status.st_mode & 0o022 == 0,
        status.st_size > 0,
        status.st_size <= Self.maximumArchiveBytes
      else {
        throw PinnedAsahiEngineExecutionError.unsafeArchive
      }

      if let expectedSizeBytes {
        guard UInt64(status.st_size) == expectedSizeBytes else {
          throw PinnedAsahiEngineExecutionError.archiveSizeMismatch
        }
      }
      if let expectedDigest {
        let handle = FileHandle(
          fileDescriptor: descriptor,
          closeOnDealloc: false
        )
        var hasher = SHA256()
        var bytesRead: UInt64 = 0
        try streamChunksAutoreleased(from: handle) { chunk in
          hasher.update(data: chunk)
          bytesRead += UInt64(chunk.count)
        }
        guard bytesRead == UInt64(status.st_size) else {
          throw PinnedAsahiEngineExecutionError.unsafeArchive
        }
        let digest = SHA256Digest.prefixedHex(hasher.finalize())
        guard digest == expectedDigest else {
          throw PinnedAsahiEngineExecutionError.archiveDigestMismatch
        }
      }
    }

    private func validateArchiveEntries(
      _ archive: URL,
      verifiedHandle: VerifiedImportedArtifactHandle? = nil
    ) throws {
      let output = Pipe()
      let process = Process()
      process.executableURL = URL(fileURLWithPath: "/usr/bin/tar")
      let inputHandle: FileHandle?
      if let verifiedHandle {
        let rewound = try duplicatedRewoundHandle(for: verifiedHandle, expectedURL: archive)
        inputHandle = rewound
        process.arguments = ["-tzf", "-"]
        process.standardInput = rewound
      } else {
        inputHandle = nil
        process.arguments = ["-tzf", archive.path]
        process.standardInput = FileHandle.nullDevice
      }
      defer { try? inputHandle?.close() }
      process.environment = Self.systemEnvironment
      process.standardOutput = output
      process.standardError = FileHandle.nullDevice
      do {
        try process.run()
      } catch {
        throw PinnedAsahiEngineExecutionError.launchFailed
      }
      try? output.fileHandleForWriting.close()
      let maxListingBytes = 8_388_608
      let readFD = output.fileHandleForReading.fileDescriptor
      var listing = Data()
      var exceededLimit = false
      var buffer = [UInt8](repeating: 0, count: 65_536)
      while true {
        let count = Darwin.read(readFD, &buffer, buffer.count)
        if count < 0 {
          if errno == EINTR { continue }
          process.terminate()
          process.waitUntilExit()
          throw PinnedAsahiEngineExecutionError.unsafeArchiveEntry
        }
        if count == 0 {
          break
        }
        if listing.count + count > maxListingBytes {
          exceededLimit = true
          process.terminate()
          break
        }
        listing.append(contentsOf: buffer[0..<count])
      }
      try? output.fileHandleForReading.close()
      process.waitUntilExit()
      guard !exceededLimit,
        process.terminationReason == .exit,
        process.terminationStatus == 0,
        !listing.isEmpty,
        listing.count <= maxListingBytes,
        let names = String(data: listing, encoding: .utf8)
      else {
        throw PinnedAsahiEngineExecutionError.unsafeArchiveEntry
      }

      for name in names.split(
        separator: "\n",
        omittingEmptySubsequences: true
      ) {
        guard !name.isEmpty,
          name.utf8.count <= 1_024,
          !name.hasPrefix("/")
        else {
          throw PinnedAsahiEngineExecutionError.unsafeArchiveEntry
        }
        let components = name.split(
          separator: "/",
          omittingEmptySubsequences: false
        )
        guard !components.contains("..") else {
          throw PinnedAsahiEngineExecutionError.unsafeArchiveEntry
        }
      }
    }

    private func extract(
      _ archive: URL,
      verifiedHandle: VerifiedImportedArtifactHandle? = nil,
      into bundle: URL
    ) throws {
      let process = Process()
      process.executableURL = URL(fileURLWithPath: "/usr/bin/tar")
      let inputHandle: FileHandle?
      if let verifiedHandle {
        let rewound = try duplicatedRewoundHandle(for: verifiedHandle, expectedURL: archive)
        inputHandle = rewound
        process.arguments =
          extractionOptions + [
            "-xzf", "-", "-C", bundle.path, "--no-same-owner",
            "--no-same-permissions",
          ]
        process.standardInput = rewound
      } else {
        inputHandle = nil
        process.arguments =
          extractionOptions + [
            "-xzf", archive.path, "-C", bundle.path, "--no-same-owner",
            "--no-same-permissions",
          ]
        process.standardInput = FileHandle.nullDevice
      }
      defer { try? inputHandle?.close() }
      process.environment = Self.systemEnvironment
      process.currentDirectoryURL = bundle
      process.standardOutput = FileHandle.nullDevice
      process.standardError = FileHandle.nullDevice
      do {
        try process.run()
        process.waitUntilExit()
      } catch {
        throw PinnedAsahiEngineExecutionError.launchFailed
      }
      guard process.terminationReason == .exit,
        process.terminationStatus == 0
      else {
        throw PinnedAsahiEngineExecutionError.extractionFailed(
          process.terminationStatus
        )
      }
    }

    private func validateExtractedBundle(_ bundle: URL) throws {
      guard
        let enumerator = FileManager.default.enumerator(
          at: bundle,
          includingPropertiesForKeys: nil,
          options: [],
          errorHandler: { _, _ in false }
        )
      else {
        throw PinnedAsahiEngineExecutionError.invalidBundle
      }

      while let url = enumerator.nextObject() as? URL {
        var status = stat()
        guard lstat(url.path, &status) == 0 else {
          throw PinnedAsahiEngineExecutionError.invalidBundle
        }
        let kind = status.st_mode & S_IFMT
        if kind == S_IFREG || kind == S_IFDIR {
          guard status.st_mode & 0o022 == 0 else {
            throw PinnedAsahiEngineExecutionError.invalidBundle
          }
        } else if kind == S_IFLNK {
          try validateSymlink(url, beneath: bundle)
        } else {
          throw PinnedAsahiEngineExecutionError.invalidBundle
        }
      }

      try requireRegularFile(
        bundle.appendingPathComponent("main.py"),
        executable: false
      )
      try requireRegularFile(Self.pythonURL(in: bundle), executable: true)
    }

    private func validateSymlink(_ url: URL, beneath bundle: URL) throws {
      let target = try FileManager.default.destinationOfSymbolicLink(
        atPath: url.path
      )
      guard !target.isEmpty, !target.hasPrefix("/") else {
        throw PinnedAsahiEngineExecutionError.invalidBundle
      }
      var depth =
        url.deletingLastPathComponent().pathComponents.count
        - bundle.pathComponents.count
      for component in target.split(
        separator: "/",
        omittingEmptySubsequences: false
      ) {
        if component == ".." {
          depth -= 1
          guard depth >= 0 else {
            throw PinnedAsahiEngineExecutionError.invalidBundle
          }
        } else if component != "." && !component.isEmpty {
          depth += 1
        }
      }
    }

    private func requireRegularFile(
      _ url: URL,
      executable: Bool
    ) throws {
      var status = stat()
      guard lstat(url.path, &status) == 0,
        (status.st_mode & S_IFMT) == S_IFREG,
        status.st_mode & 0o022 == 0,
        !executable || status.st_mode & 0o111 != 0
      else {
        throw PinnedAsahiEngineExecutionError.invalidBundle
      }
    }

    private func preparePersistentJournal(
      for package: ImportedEngineHandoffPackage
    ) throws -> URL {
      guard
        let bindingDigest = SHA256Digest(
          rawValue: package.bindingDigest
        )
      else {
        throw PinnedAsahiEngineExecutionError.unsafeTranscript
      }
      let identifier = bindingDigest.hexadecimal

      let directory = package.packageURL
        .deletingLastPathComponent()
        .appendingPathComponent("execution-journals", isDirectory: true)
      if !FileManager.default.fileExists(atPath: directory.path) {
        try FileManager.default.createDirectory(
          at: directory,
          withIntermediateDirectories: false,
          attributes: [.posixPermissions: 0o700]
        )
      }
      try validateJournalDirectory(directory)

      let journal = directory.appendingPathComponent("\(identifier).jsonl")
      let descriptor = Darwin.open(
        journal.path,
        O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW,
        S_IRUSR | S_IWUSR
      )
      guard descriptor >= 0 else {
        throw PinnedAsahiEngineExecutionError.unsafeTranscript
      }
      var status = stat()
      guard fstat(descriptor, &status) == 0,
        (status.st_mode & S_IFMT) == S_IFREG,
        status.st_mode & 0o077 == 0,
        status.st_uid == expectedFileOwnerID(),
        status.st_size <= Self.maximumTranscriptBytes
      else {
        Darwin.close(descriptor)
        throw PinnedAsahiEngineExecutionError.unsafeTranscript
      }
      Darwin.close(descriptor)
      return journal
    }

    private func validateJournalDirectory(_ directory: URL) throws {
      var status = stat()
      guard lstat(directory.path, &status) == 0,
        (status.st_mode & S_IFMT) == S_IFDIR,
        status.st_mode & 0o077 == 0,
        status.st_uid == expectedFileOwnerID()
      else {
        throw PinnedAsahiEngineExecutionError.unsafeTranscript
      }
    }

    private func readTranscript(_ journal: URL) throws -> Data {
      let descriptor = Darwin.open(
        journal.path,
        O_RDONLY | O_CLOEXEC | O_NOFOLLOW
      )
      guard descriptor >= 0 else {
        throw PinnedAsahiEngineExecutionError.unsafeTranscript
      }
      defer { Darwin.close(descriptor) }

      var status = stat()
      guard fstat(descriptor, &status) == 0,
        (status.st_mode & S_IFMT) == S_IFREG,
        status.st_mode & 0o077 == 0,
        status.st_size > 0,
        status.st_size <= Self.maximumTranscriptBytes
      else {
        throw PinnedAsahiEngineExecutionError.unsafeTranscript
      }
      let handle = FileHandle(
        fileDescriptor: descriptor,
        closeOnDealloc: false
      )
      guard let data = try handle.readToEnd(),
        data.count == Int(status.st_size),
        data.last == 0x0A
      else {
        throw PinnedAsahiEngineExecutionError.unsafeTranscript
      }
      return data
    }

    private func writePrivateJSON<T: Encodable>(
      _ value: T,
      to destination: URL
    ) throws {
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
      let data = try encoder.encode(value)
      try data.write(to: destination, options: .withoutOverwriting)
      try FileManager.default.setAttributes(
        [.posixPermissions: 0o400],
        ofItemAtPath: destination.path
      )
    }

    private static func pythonURL(in bundle: URL) -> URL {
      bundle.appendingPathComponent(
        "Frameworks/Python.framework/Versions/3.13/bin/python3.13"
      )
    }

    private static let systemEnvironment = [
      "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
      "LC_ALL": "C",
      "LANG": "C",
    ]

    private struct RecoveryRetryIdentity {
      let planDigest: String
      let deviceIdentifier: String
      let storeIdentifier: String

      init(package: ImportedEngineHandoffPackage) {
        planDigest = package.planDigest
        deviceIdentifier = package.deviceIdentifier
        storeIdentifier = package.storeIdentifier
      }
    }
  }
#endif
