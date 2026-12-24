#if os(macOS)
  import CryptoKit
  import Darwin
  import Foundation

  public enum NativeStage1JournalError: Error, Equatable, Sendable {
    case unsafeJournalPath(String)
    case corruptJournal(String)
    case planIntegrity(String)
    case ambiguousMutationState(String)
    case preparedResumeMismatch(String)
    case retryNotEligible(String)
    case ioFailed(operation: String, errno: Int32)
  }

  /// Three-way outcome of rolling back an uncommitted 4th journal record
  /// (`apfs_preparation_started`), mirroring `omarchy_stage1.py:74-212`.
  public enum JournalRollbackOutcome: Equatable, Sendable {
    /// Preconditions failed or I/O error occurred before `rename`; 4-line
    /// journal on disk and in-memory state remain untouched (fail closed).
    case notRolledBack
    /// `rename` published the exact original 3-line prefix, in-memory state was
    /// updated, and parent directory `fsync` succeeded (`diskUnchanged = true`).
    case rolledBack
    /// `rename` published the 3-line prefix and in-memory state was updated,
    /// but post-rename parent directory `fsync` failed (`diskUnchanged = false`
    /// conservatively in failure notices).
    case rolledBackUnflushedDirectory
  }

  /// Parsed `apfs-target-prepared.evidence` matching
  /// `NativeTargetPartitioner.encodeTargetEvidence` and `omarchy_asahi.py:2646-2657`.
  public struct APFSTargetPreparedEvidence: Codable, Equatable, Sendable {
    public let offsetBytes: UInt64
    public let partitionIdentifier: String
    public let planDigest: String
    public let sizeBytes: UInt64
    /// Observed stub partition UUID preserved verbatim (not force-cased).
    public let uuid: String

    enum CodingKeys: String, CodingKey {
      case offsetBytes = "offset_bytes"
      case partitionIdentifier = "partition_identifier"
      case planDigest = "plan_digest"
      case sizeBytes = "size_bytes"
      case uuid
    }

    public init(
      offsetBytes: UInt64,
      partitionIdentifier: String,
      planDigest: String,
      sizeBytes: UInt64,
      uuid: String
    ) {
      self.offsetBytes = offsetBytes
      self.partitionIdentifier = partitionIdentifier
      self.planDigest = planDigest
      self.sizeBytes = sizeBytes
      self.uuid = uuid
    }

    public func canonicalJSONData() throws -> Data {
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
      encoder.keyEncodingStrategy = .convertToSnakeCase
      return try encoder.encode(self)
    }

    public static func decodeStrict(from data: Data) throws -> APFSTargetPreparedEvidence {
      guard let raw = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
        Set(raw.keys) == [
          "offset_bytes", "partition_identifier", "plan_digest", "size_bytes", "uuid",
        ]
      else {
        throw NativeStage1JournalError.corruptJournal(
          "apfs-target-prepared evidence keys do not match v1 schema")
      }
      return try JSONDecoder().decode(APFSTargetPreparedEvidence.self, from: data)
    }
  }

  /// Exact 8-field `populated_partitions` item matching `omarchy_asahi.py:2711-2738`
  /// and `RecoveryAccountHandoff.swift:778-787, 920-947`.
  public struct PopulatedPartitionEvidence: Codable, Equatable, Sendable {
    public static let copiedTreeVerification = "copied-tree-sha256"
    public static let rawPrefixVerification = "raw-prefix-sha256"
    public static let writeFlushedVerification = "source-sha256-write-flushed-v1"

    public let contentSHA256: String
    public let installedBytes: UInt64
    public let name: String
    public let partitionIdentifier: String
    public let partitionSizeBytes: UInt64
    /// Lowercase partition UUID matching `omarchy_asahi.py:2457-2466` and
    /// `NativeRawPartitionWriter.swift:758-765`.
    public let partitionUUID: String
    /// `"esp"`, `"boot.img"`, or `"root.img"`.
    public let population: String
    public let verification: String

    enum CodingKeys: String, CodingKey {
      case contentSHA256 = "content_sha256"
      case installedBytes = "installed_bytes"
      case name
      case partitionIdentifier = "partition_identifier"
      case partitionSizeBytes = "partition_size_bytes"
      case partitionUUID = "partition_uuid"
      case population
      case verification
    }

    public init(
      name: String,
      partitionIdentifier: String,
      partitionUUID: String,
      partitionSizeBytes: UInt64,
      population: String,
      installedBytes: UInt64,
      verification: String,
      contentSHA256: String
    ) {
      self.name = name
      self.partitionIdentifier = partitionIdentifier
      self.partitionUUID = partitionUUID.lowercased()
      self.partitionSizeBytes = partitionSizeBytes
      self.population = population
      self.installedBytes = installedBytes
      self.verification = verification
      self.contentSHA256 = contentSHA256.lowercased()
    }
  }

  /// Exact 4-key `startup_volume_icon` object matching `omarchy_asahi.py:2767-2772`.
  public struct StartupVolumeIconEvidence: Codable, Equatable, Sendable {
    public static let expectedVerification = "stub-file-sha256"

    public let contentSHA256: String
    public let installedBytes: UInt64
    public let member: String
    public let verification: String

    enum CodingKeys: String, CodingKey {
      case contentSHA256 = "content_sha256"
      case installedBytes = "installed_bytes"
      case member
      case verification
    }

    public init(
      member: String = NativeFullOSPackageMetadata.expectedIcon,
      installedBytes: UInt64,
      contentSHA256: String,
      verification: String = StartupVolumeIconEvidence.expectedVerification
    ) {
      self.member = member
      self.installedBytes = installedBytes
      self.contentSHA256 = contentSHA256.lowercased()
      self.verification = verification
    }
  }

  /// Exact `stub-and-esp-installed.evidence` payload matching
  /// `omarchy_asahi.py:2711-2772` and `RecoveryAccountHandoff.swift:778-787`.
  public struct StubAndESPInstalledEvidence: Codable, Equatable, Sendable {
    /// Uppercase APFS volume group UUID.
    public let apfsVGID: String
    /// Lowercase EFI partition UUID (exact string match with
    /// `populatedPartitions[0].partitionUUID`).
    public let efiPartition: String
    public let planDigest: String
    /// Exact 3-element array ordered `EFI`, `Boot`, `Root`.
    public let populatedPartitions: [PopulatedPartitionEvidence]
    public let startupVolumeIcon: StartupVolumeIconEvidence
    public let systemVolume: String

    enum CodingKeys: String, CodingKey {
      case apfsVGID = "apfs_vgid"
      case efiPartition = "efi_partition"
      case planDigest = "plan_digest"
      case populatedPartitions = "populated_partitions"
      case startupVolumeIcon = "startup_volume_icon"
      case systemVolume = "system_volume"
    }

    public init(
      apfsVGID: String,
      efiPartition: String,
      planDigest: String,
      populatedPartitions: [PopulatedPartitionEvidence],
      startupVolumeIcon: StartupVolumeIconEvidence,
      systemVolume: String
    ) {
      self.apfsVGID = apfsVGID.uppercased()
      self.efiPartition = efiPartition.lowercased()
      self.planDigest = planDigest
      self.populatedPartitions = populatedPartitions
      self.startupVolumeIcon = startupVolumeIcon
      self.systemVolume = systemVolume
    }

    public func canonicalJSONData() throws -> Data {
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
      encoder.keyEncodingStrategy = .convertToSnakeCase
      return try encoder.encode(self)
    }

    public static func decodeStrict(from data: Data) throws -> StubAndESPInstalledEvidence {
      let expectedTopKeys: Set<String> = [
        "apfs_vgid", "efi_partition", "plan_digest", "populated_partitions",
        "startup_volume_icon", "system_volume",
      ]
      let expectedPartitionKeys: Set<String> = [
        "content_sha256", "installed_bytes", "name", "partition_identifier",
        "partition_size_bytes", "partition_uuid", "population", "verification",
      ]
      let expectedIconKeys: Set<String> = [
        "content_sha256", "installed_bytes", "member", "verification",
      ]
      guard let raw = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
        Set(raw.keys) == expectedTopKeys,
        let rawPartitions = raw["populated_partitions"] as? [[String: Any]],
        rawPartitions.count == 3,
        rawPartitions.allSatisfy({ Set($0.keys) == expectedPartitionKeys }),
        let rawIcon = raw["startup_volume_icon"] as? [String: Any],
        Set(rawIcon.keys) == expectedIconKeys
      else {
        throw NativeStage1JournalError.corruptJournal(
          "stub-and-esp-installed evidence keys do not match v1 schema")
      }
      return try JSONDecoder().decode(StubAndESPInstalledEvidence.self, from: data)
    }
  }

  /// Exact `recovery-handoff-prepared.evidence` payload.
  public struct RecoveryHandoffPreparedEvidence: Codable, Equatable, Sendable {
    public let outcome: String
    public let planDigest: String

    enum CodingKeys: String, CodingKey {
      case outcome
      case planDigest = "plan_digest"
    }

    public init(planDigest: String, outcome: String = "awaiting_recovery") {
      self.outcome = outcome
      self.planDigest = planDigest
    }

    public func canonicalJSONData() throws -> Data {
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
      encoder.keyEncodingStrategy = .convertToSnakeCase
      return try encoder.encode(self)
    }
  }

  /// Raw parsed v1 journal record preserving exact sequence, event order, and
  /// wire bytes (since `AppleInstallerTrustCore.validateEngineTranscript`
  /// intentionally discards `event` records).
  public struct RawJournalRecord: Sendable {
    public let sequence: Int
    public let type: String
    public let rawLine: Data
    public let eventName: String?
    public let checkpointIdentifier: String?
    public let checkpointPhase: String?
    public let checkpointEvidenceDigest: String?
    public let completionOutcome: String?
    public let planDigest: String?
  }

  /// High-level classification of an execution journal's 0..10 record prefix
  /// for ordinary `free`/`resize` installations.
  public enum Stage1JournalResumeState: Equatable, Sendable {
    case empty
    case inspected
    case inventoried
    case planned
    case ambiguousAPFSPreparation
    case apfsTargetPrepared
    case ambiguousStubAndESP
    case stubAndESPInstalled
    case recoveryHandoffStarted
    case recoveryHandoffPrepared
    case completedAwaitingRecovery
  }

  /// Durable root-owned `v1` JSONL execution journal, companion evidence store,
  /// `.performance.jsonl` sidecar writer, and atomic 4→3 rollback engine.
  public final class NativeStage1ExecutionJournal: @unchecked Sendable {
    public static let maximumLineBytes = 65_536
    public static let maximumJournalBytes = 4 * 1_024 * 1_024
    public static let maximumPerformanceLogBytes = 1 * 1_024 * 1_024
    public static let maximumEvidenceBytes = 1 * 1_024 * 1_024

    public let journalURL: URL
    public let performanceLogURL: URL
    public let partitionsReceiptURL: URL
    public let systemMountRestoreURL: URL
    public let expectedOwner: uid_t

    public private(set) var records: [RawJournalRecord] = []
    private(set) var inspection: EngineInspectionMessage?
    private(set) var inventory: EngineInventoryMessage?
    private(set) var plan: EnginePlanMessage?
    public private(set) var events: Set<String> = []
    public private(set) var checkpoints: [String: (phase: String, evidenceDigest: String)] = [:]
    public private(set) var completionOutcome: String?

    public init(
      workingDirectory: URL,
      bindingDigest: String,
      expectedOwner: uid_t = geteuid()
    ) throws {
      guard
        let resolvedURL = EngineJournalLocator.journalURL(
          workingDirectory: workingDirectory,
          bindingDigest: bindingDigest
        )
      else {
        throw NativeStage1JournalError.unsafeJournalPath("invalid binding digest for journal")
      }
      self.journalURL = resolvedURL
      self.performanceLogURL = URL(
        fileURLWithPath: "\(resolvedURL.path).performance.jsonl",
        isDirectory: false
      )
      self.partitionsReceiptURL = URL(
        fileURLWithPath: "\(resolvedURL.path).partitions.receipt",
        isDirectory: false
      )
      self.systemMountRestoreURL = URL(
        fileURLWithPath: "\(resolvedURL.path).system-mount-restore.json",
        isDirectory: false
      )
      self.expectedOwner = expectedOwner

      try prepareDirectoryAndLoadExisting()
    }

    public func evidenceURL(for identifier: String) -> URL {
      URL(
        fileURLWithPath: "\(journalURL.path).\(identifier).evidence",
        isDirectory: false
      )
    }

    /// Classifies the current 0..10 prefix state strictly against the complete
    /// ordinary `free`/`resize` stage sequence (`omarchy_stage1.py:29-49`),
    /// validating EVERY record from index `0` up to `records.count - 1` and
    /// matching `plan_digest` across all post-plan records.
    public func classifyResumeState() throws -> Stage1JournalResumeState {
      let count = records.count
      guard count <= 10 else {
        throw NativeStage1JournalError.corruptJournal(
          "unexpected journal record count \(count)")
      }
      if count == 0 { return .empty }

      let expectedPlanDigest = plan?.planDigest
      for index in 0..<count {
        let rec = records[index]
        guard rec.sequence == index + 1 else {
          throw NativeStage1JournalError.corruptJournal("non-contiguous sequence at \(index + 1)")
        }
        switch index {
        case 0:
          guard rec.type == "inspection", inspection != nil else {
            throw NativeStage1JournalError.corruptJournal("record 1 must be inspection")
          }
        case 1:
          guard rec.type == "inventory", inventory != nil else {
            throw NativeStage1JournalError.corruptJournal("record 2 must be inventory")
          }
        case 2:
          guard rec.type == "plan", expectedPlanDigest != nil else {
            throw NativeStage1JournalError.corruptJournal("record 3 must be plan")
          }
        case 3:
          guard rec.type == "event",
            rec.eventName == "apfs_preparation_started",
            rec.planDigest == expectedPlanDigest
          else {
            throw NativeStage1JournalError.corruptJournal(
              "record 4 must be event apfs_preparation_started")
          }
        case 4:
          guard rec.type == "checkpoint",
            rec.checkpointIdentifier == "apfs-target-prepared",
            rec.checkpointPhase == "apfs_preparation",
            rec.planDigest == expectedPlanDigest
          else {
            throw NativeStage1JournalError.corruptJournal(
              "record 5 must be checkpoint apfs-target-prepared")
          }
        case 5:
          guard rec.type == "event",
            rec.eventName == "stub_and_esp_started",
            rec.planDigest == expectedPlanDigest
          else {
            throw NativeStage1JournalError.corruptJournal(
              "record 6 must be event stub_and_esp_started")
          }
        case 6:
          guard rec.type == "checkpoint",
            rec.checkpointIdentifier == "stub-and-esp-installed",
            rec.checkpointPhase == "stub_and_esp",
            rec.planDigest == expectedPlanDigest
          else {
            throw NativeStage1JournalError.corruptJournal(
              "record 7 must be checkpoint stub-and-esp-installed")
          }
        case 7:
          guard rec.type == "event",
            rec.eventName == "recovery_handoff_started",
            rec.planDigest == expectedPlanDigest
          else {
            throw NativeStage1JournalError.corruptJournal(
              "record 8 must be event recovery_handoff_started")
          }
        case 8:
          guard rec.type == "checkpoint",
            rec.checkpointIdentifier == "recovery-handoff-prepared",
            rec.checkpointPhase == "awaiting_recovery",
            rec.planDigest == expectedPlanDigest
          else {
            throw NativeStage1JournalError.corruptJournal(
              "record 9 must be checkpoint recovery-handoff-prepared")
          }
        case 9:
          guard rec.type == "completion",
            rec.completionOutcome == "awaiting_recovery",
            rec.planDigest == expectedPlanDigest
          else {
            throw NativeStage1JournalError.corruptJournal(
              "record 10 must be completion awaiting_recovery")
          }
        default:
          throw NativeStage1JournalError.corruptJournal("unexpected journal record \(index + 1)")
        }
      }

      switch count {
      case 1: return .inspected
      case 2: return .inventoried
      case 3: return .planned
      case 4: return .ambiguousAPFSPreparation
      case 5: return .apfsTargetPrepared
      case 6: return .ambiguousStubAndESP
      case 7: return .stubAndESPInstalled
      case 8: return .recoveryHandoffStarted
      case 9: return .recoveryHandoffPrepared
      case 10: return .completedAwaitingRecovery
      default:
        throw NativeStage1JournalError.corruptJournal("unexpected journal record count \(count)")
      }
    }

    func appendInspection(_ payload: EngineInspectionMessage) throws {
      if let existing = inspection {
        guard existing == payload else {
          throw NativeStage1JournalError.planIntegrity("inspection changed during resume")
        }
        return
      }
      guard records.isEmpty else {
        throw NativeStage1JournalError.corruptJournal("inspection must be record 1")
      }
      try appendEnvelope(type: "inspection", payload: payload)
      inspection = payload
    }

    /// Appends record 2 (`inventory`) or, when resuming at record 2 (before
    /// `plan`), merges live inventory with the exact `omarchy_contract.py:91-139`
    /// semantics (matching geometry, taking `max` of recorded and current
    /// minima, and clamping optional recommendation pairs).
    func recordOrMergeInventory(_ live: EngineInventoryMessage) throws
      -> EngineInventoryMessage
    {
      if let existing = inventory {
        if existing == live {
          return existing
        }
        guard plan == nil, existing.layoutDigest == live.layoutDigest,
          existing.systemStoreIdentifier == live.systemStoreIdentifier,
          existing.candidates.count == live.candidates.count
        else {
          throw NativeStage1JournalError.planIntegrity("inventory changed during resume")
        }
        var mergedCandidates = [EngineInstallCandidate]()
        mergedCandidates.reserveCapacity(existing.candidates.count)
        for (recorded, current) in zip(existing.candidates, live.candidates) {
          guard recorded.kind == current.kind,
            recorded.sourceIdentifier == current.sourceIdentifier,
            recorded.offsetBytes == current.offsetBytes,
            recorded.lengthBytes == current.lengthBytes
          else {
            throw NativeStage1JournalError.planIntegrity("inventory changed during resume")
          }
          let mergedMinInstall = max(recorded.minimumInstallBytes, current.minimumInstallBytes)
          let mergedMinContainer = max(
            recorded.minimumContainerBytes, current.minimumContainerBytes)
          let mergedRecInstall = current.recommendedInstallBytes.map { max($0, mergedMinInstall) }
          let mergedRecContainer = current.recommendedContainerBytes.map {
            max($0, mergedMinContainer)
          }
          mergedCandidates.append(
            EngineInstallCandidate(
              kind: current.kind,
              sourceIdentifier: current.sourceIdentifier,
              offsetBytes: current.offsetBytes,
              lengthBytes: current.lengthBytes,
              minimumInstallBytes: mergedMinInstall,
              minimumContainerBytes: mergedMinContainer,
              identityDigest: current.identityDigest,
              recommendedInstallBytes: mergedRecInstall,
              recommendedContainerBytes: mergedRecContainer
            )
          )
        }
        let provisional = EngineInventoryMessage(
          layoutDigest: "",
          systemStoreIdentifier: live.systemStoreIdentifier,
          candidates: mergedCandidates
        )
        let merged = EngineInventoryMessage(
          layoutDigest: provisional.computedLayoutDigest,
          systemStoreIdentifier: live.systemStoreIdentifier,
          candidates: mergedCandidates
        )
        self.inventory = merged
        return merged
      }

      guard records.count == 1, inspection != nil else {
        throw NativeStage1JournalError.corruptJournal("inventory must be record 2")
      }
      try appendEnvelope(type: "inventory", payload: live)
      inventory = live
      return live
    }

    func appendPlan(_ payload: EnginePlanMessage) throws {
      if let existing = plan {
        guard existing.planDigest == payload.planDigest else {
          throw NativeStage1JournalError.planIntegrity("admitted plan journal mismatch")
        }
        return
      }
      guard records.count == 2, inventory != nil else {
        throw NativeStage1JournalError.corruptJournal("plan must be record 3")
      }
      try appendEnvelope(type: "plan", payload: payload)
      plan = payload
    }

    public func appendEvent(planDigest: String, name: String) throws {
      struct EventPayload: Encodable {
        let name: String
        let planDigest: String
        enum CodingKeys: String, CodingKey {
          case name
          case planDigest = "plan_digest"
        }
      }
      try appendEnvelope(type: "event", payload: EventPayload(name: name, planDigest: planDigest))
      events.insert(name)
    }

    public func appendCheckpoint(
      planDigest: String,
      identifier: String,
      phase: String,
      evidenceData: Data
    ) throws {
      guard !evidenceData.isEmpty, evidenceData.count <= Self.maximumEvidenceBytes else {
        throw NativeStage1JournalError.corruptJournal("invalid checkpoint evidence size")
      }
      let evidenceDigest = SHA256Digest(hashing: evidenceData).rawValue
      let destURL = evidenceURL(for: identifier)
      try writeAtomicPrivateFile(evidenceData, to: destURL)

      struct CheckpointPayload: Encodable {
        let evidenceDigest: String
        let identifier: String
        let phase: String
        let planDigest: String
        enum CodingKeys: String, CodingKey {
          case evidenceDigest = "evidence_digest"
          case identifier
          case phase
          case planDigest = "plan_digest"
        }
      }
      try appendEnvelope(
        type: "checkpoint",
        payload: CheckpointPayload(
          evidenceDigest: evidenceDigest,
          identifier: identifier,
          phase: phase,
          planDigest: planDigest
        )
      )
      checkpoints[identifier] = (phase: phase, evidenceDigest: evidenceDigest)
    }

    public func appendCompletion(planDigest: String, outcome: String = "awaiting_recovery") throws {
      struct CompletionPayload: Encodable {
        let outcome: String
        let planDigest: String
        enum CodingKeys: String, CodingKey {
          case outcome
          case planDigest = "plan_digest"
        }
      }
      try appendEnvelope(
        type: "completion",
        payload: CompletionPayload(outcome: outcome, planDigest: planDigest)
      )
      completionOutcome = outcome
    }

    /// Reads and verifies a checkpoint companion evidence file against the
    /// SHA-256 digest recorded in the journal checkpoint record.
    public func readVerifiedEvidence(for identifier: String) throws -> Data {
      guard let checkpoint = checkpoints[identifier] else {
        throw NativeStage1JournalError.corruptJournal(
          "missing checkpoint \(identifier) in journal")
      }
      let data = try readPrivateRegularFile(
        at: evidenceURL(for: identifier), maximumBytes: Self.maximumEvidenceBytes)
      let actualDigest = SHA256Digest(hashing: data).rawValue
      guard actualDigest == checkpoint.evidenceDigest else {
        throw NativeStage1JournalError.preparedResumeMismatch(
          "checkpoint evidence digest mismatch for \(identifier)")
      }
      return data
    }

    /// Reads the raw on-disk journal bytes (bounded by `maximumJournalBytes`).
    public func readTranscriptData() throws -> Data {
      try readPrivateRegularFile(at: journalURL, maximumBytes: Self.maximumJournalBytes)
    }

    /// Appends one timing line to `<journal>.performance.jsonl` (`0o600`,
    /// `O_NOFOLLOW`), matching `omarchy_image.py:21-40` and respecting
    /// `UncommittedAPFSJournalReconciler`'s size limit.
    public func recordPerformance(
      phase: String,
      seconds: Double,
      outcome: String,
      extraFields: [String: Any] = [:]
    ) {
      var payload: [String: Any] = [
        "phase": phase,
        "seconds": seconds,
        "outcome": outcome,
      ]
      for (key, value) in extraFields {
        payload[key] = value
      }
      guard
        var line = try? JSONSerialization.data(
          withJSONObject: payload,
          options: [.sortedKeys, .withoutEscapingSlashes]
        )
      else {
        return
      }
      line.append(0x0A)
      let fd = Darwin.open(
        performanceLogURL.path,
        O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC,
        0o600
      )
      guard fd >= 0 else { return }
      defer { Darwin.close(fd) }
      var st = stat()
      guard fstat(fd, &st) == 0,
        (st.st_mode & S_IFMT) == S_IFREG,
        st.st_uid == expectedOwner,
        st.st_mode & 0o077 == 0,
        st.st_size >= 0,
        Int(st.st_size) + line.count <= Self.maximumPerformanceLogBytes
      else {
        return
      }
      _ = fchmod(fd, 0o600)
      _ = try? PayloadZIPArchive.writeAll(fd: fd, data: line)
    }

    /// Exact port of `omarchy_stage1.py:74-212`: atomically replaces a 4-line
    /// journal (`inspection`, `inventory`, `plan`, `event:<eventName>`) with
    /// the exact original 3-line prefix. Always unlinks any unpublished temp
    /// file before returning `.notRolledBack` so `UncommittedAPFSJournalReconciler`
    /// never sees a stray `.rollback.*` file.
    public func rollbackUncommittedEvent(
      _ eventName: String,
      renameFile: (String, String) -> Int32 = { Darwin.rename($0, $1) },
      fsyncDirectory: (Int32) -> Int32 = { Darwin.fsync($0) }
    ) -> JournalRollbackOutcome {
      guard completionOutcome == nil,
        checkpoints.isEmpty,
        events == [eventName],
        records.count == 4,
        records.map(\.type) == ["inspection", "inventory", "plan", "event"],
        records[3].eventName == eventName
      else {
        return .notRolledBack
      }

      let parentDir = journalURL.deletingLastPathComponent()
      var tempURL: URL?
      defer {
        if let tempURL {
          _ = Darwin.unlink(tempURL.path)
        }
      }
      do {
        let diskBytes = try readPrivateRegularFile(
          at: journalURL,
          maximumBytes: Self.maximumJournalBytes
        )
        guard diskBytes.last == 0x0A else { return .notRolledBack }
        let rawLines = diskBytes.dropLast().split(
          separator: 0x0A,
          omittingEmptySubsequences: false
        )
        guard rawLines.count == 4 else { return .notRolledBack }
        for (diskLine, memRecord) in zip(rawLines, records) {
          guard Data(diskLine) == memRecord.rawLine else {
            return .notRolledBack
          }
        }
        var kept = Data()
        for idx in 0..<3 {
          kept.append(rawLines[idx])
          kept.append(0x0A)
        }

        let tmpName =
          ".\(journalURL.lastPathComponent).rollback.\(getpid()).\(UUID().uuidString.prefix(12).lowercased())"
        let candidateTmp = parentDir.appendingPathComponent(tmpName, isDirectory: false)
        let fd = Darwin.open(
          candidateTmp.path,
          O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
          0o600
        )
        guard fd >= 0 else { return .notRolledBack }
        tempURL = candidateTmp
        do {
          guard fchmod(fd, 0o600) == 0 else {
            throw NativeStage1JournalError.ioFailed(operation: "fchmod", errno: errno)
          }
          try PayloadZIPArchive.writeAll(fd: fd, data: kept)
          guard fsync(fd) == 0 else {
            throw NativeStage1JournalError.ioFailed(operation: "fsync", errno: errno)
          }
          Darwin.close(fd)
        } catch {
          Darwin.close(fd)
          throw error
        }
        guard renameFile(candidateTmp.path, journalURL.path) == 0 else {
          return .notRolledBack
        }
        tempURL = nil
      } catch {
        return .notRolledBack
      }

      // Publication boundary passed: immediately align in-memory state with the
      // published 3-line journal before flushing parent directory.
      records.removeLast()
      events.remove(eventName)

      let dirFD = Darwin.open(
        parentDir.path,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard dirFD >= 0 else {
        return .rolledBackUnflushedDirectory
      }
      defer { Darwin.close(dirFD) }
      guard fsyncDirectory(dirFD) == 0 else {
        return .rolledBackUnflushedDirectory
      }
      return .rolledBack
    }

    /// True ONLY when the on-disk root-owned journal exists, is readable, and
    /// holds either 0 bytes or strictly read-only `inspection`/`inventory`/`plan`
    /// records (`PinnedAsahiEngineExecutor.swift:414-451`).
    public func provesNoMutationOnDisk() -> Bool {
      guard
        let data = try? readPrivateRegularFile(
          at: journalURL,
          maximumBytes: Self.maximumJournalBytes
        )
      else {
        return false
      }
      if data.isEmpty { return true }
      guard data.last == 0x0A else { return false }
      let readOnlyTypes: Set<String> = ["inspection", "inventory", "plan"]
      for line in data.split(separator: 0x0A, omittingEmptySubsequences: true) {
        guard
          let obj = try? JSONSerialization.jsonObject(with: Data(line)) as? [String: Any],
          let type = obj["type"] as? String,
          readOnlyTypes.contains(type)
        else {
          return false
        }
      }
      return true
    }

    /// Evaluates broad 8-record Recovery authorization retry eligibility via
    /// `RecoveryAuthorizationRetryCheckpoint.isEligible(...)`, matching
    /// `PinnedAsahiEngineExecutor.swift:453-482`.
    public func isRecoveryAuthorizationRetryEligible(
      planDigest: String,
      deviceIdentifier: String,
      storeIdentifier: String
    ) -> Bool {
      guard
        let transcript = try? readPrivateRegularFile(
          at: journalURL,
          maximumBytes: Self.maximumJournalBytes
        ),
        let apfsEvidence = try? readPrivateRegularFile(
          at: evidenceURL(for: "apfs-target-prepared"),
          maximumBytes: Self.maximumEvidenceBytes
        ),
        let installedEvidence = try? readPrivateRegularFile(
          at: evidenceURL(for: "stub-and-esp-installed"),
          maximumBytes: Self.maximumEvidenceBytes
        )
      else {
        return false
      }
      return RecoveryAuthorizationRetryCheckpoint.isEligible(
        transcript: transcript,
        planDigest: planDigest,
        deviceIdentifier: deviceIdentifier,
        storeIdentifier: storeIdentifier,
        checkpointEvidence: [
          "apfs-target-prepared": apfsEvidence,
          "stub-and-esp-installed": installedEvidence,
        ]
      )
    }

    // MARK: - Internal Helpers

    private func prepareDirectoryAndLoadExisting() throws {
      let journalsDir = journalURL.deletingLastPathComponent()
      var dirStat = stat()
      if lstat(journalsDir.path, &dirStat) != 0 {
        guard errno == ENOENT, Darwin.mkdir(journalsDir.path, 0o700) == 0 else {
          throw NativeStage1JournalError.unsafeJournalPath(journalsDir.path)
        }
        try fsyncDirectory(at: journalsDir.deletingLastPathComponent())
      }
      guard lstat(journalsDir.path, &dirStat) == 0,
        (dirStat.st_mode & S_IFMT) == S_IFDIR,
        dirStat.st_uid == expectedOwner,
        dirStat.st_mode & 0o077 == 0
      else {
        throw NativeStage1JournalError.unsafeJournalPath(journalsDir.path)
      }

      var fileStat = stat()
      if lstat(journalURL.path, &fileStat) != 0 {
        guard errno == ENOENT else {
          throw NativeStage1JournalError.ioFailed(operation: "lstat(journal)", errno: errno)
        }
        let fd = Darwin.open(
          journalURL.path,
          O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
          0o600
        )
        guard fd >= 0 else {
          throw NativeStage1JournalError.ioFailed(operation: "open(create journal)", errno: errno)
        }
        defer { Darwin.close(fd) }
        guard fchmod(fd, 0o600) == 0, fsync(fd) == 0 else {
          throw NativeStage1JournalError.ioFailed(operation: "fsync(create journal)", errno: errno)
        }
        try fsyncDirectory(at: journalsDir)
        return
      }

      let rawData = try readPrivateRegularFile(
        at: journalURL,
        maximumBytes: Self.maximumJournalBytes
      )
      if rawData.isEmpty {
        // Explicit 0-byte empty journal handling before TrustCore (which
        // rejects empty transcripts).
        return
      }
      guard rawData.last == 0x0A else {
        throw NativeStage1JournalError.corruptJournal("journal missing terminating newline")
      }
      let lines = rawData.dropLast().split(separator: 0x0A, omittingEmptySubsequences: false)
      var parsedRecords = [RawJournalRecord]()
      parsedRecords.reserveCapacity(lines.count)
      for (index, rawLineSlice) in lines.enumerated() {
        let lineData = Data(rawLineSlice)
        guard !lineData.isEmpty, lineData.count <= Self.maximumLineBytes else {
          throw NativeStage1JournalError.corruptJournal(
            "journal line \(index + 1) size out of bounds")
        }
        guard
          let obj = try? JSONSerialization.jsonObject(with: lineData) as? [String: Any],
          Set(obj.keys) == ["schema_version", "sequence", "type", "payload"],
          obj["schema_version"] as? Int == 1,
          obj["sequence"] as? Int == index + 1,
          let type = obj["type"] as? String,
          let payload = obj["payload"] as? [String: Any]
        else {
          throw NativeStage1JournalError.corruptJournal(
            "malformed v1 envelope at sequence \(index + 1)")
        }

        let payloadData = try JSONSerialization.data(
          withJSONObject: payload,
          options: [.sortedKeys, .withoutEscapingSlashes]
        )
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase

        var eventName: String?
        var checkpointID: String?
        var checkpointPhase: String?
        var checkpointDigest: String?
        var outcome: String?
        var recordPlanDigest: String?

        switch type {
        case "inspection":
          inspection = try decoder.decode(EngineInspectionMessage.self, from: payloadData)
        case "inventory":
          inventory = try decoder.decode(EngineInventoryMessage.self, from: payloadData)
        case "plan":
          let decoded = try decoder.decode(EnginePlanMessage.self, from: payloadData)
          plan = decoded
          recordPlanDigest = decoded.planDigest
        case "event":
          guard Set(payload.keys) == ["plan_digest", "name"],
            let pd = payload["plan_digest"] as? String,
            let name = payload["name"] as? String
          else {
            throw NativeStage1JournalError.corruptJournal("invalid event record at \(index + 1)")
          }
          eventName = name
          recordPlanDigest = pd
          events.insert(name)
        case "checkpoint":
          guard Set(payload.keys) == ["plan_digest", "identifier", "phase", "evidence_digest"],
            let pd = payload["plan_digest"] as? String,
            let id = payload["identifier"] as? String,
            let phase = payload["phase"] as? String,
            let digest = payload["evidence_digest"] as? String,
            SHA256Digest(rawValue: digest) != nil
          else {
            throw NativeStage1JournalError.corruptJournal(
              "invalid checkpoint record at \(index + 1)")
          }
          checkpointID = id
          checkpointPhase = phase
          checkpointDigest = digest
          recordPlanDigest = pd
          checkpoints[id] = (phase: phase, evidenceDigest: digest)
        case "completion":
          guard Set(payload.keys) == ["plan_digest", "outcome"],
            let pd = payload["plan_digest"] as? String,
            let out = payload["outcome"] as? String
          else {
            throw NativeStage1JournalError.corruptJournal(
              "invalid completion record at \(index + 1)")
          }
          outcome = out
          recordPlanDigest = pd
          completionOutcome = out
        default:
          throw NativeStage1JournalError.corruptJournal("unknown record type \(type)")
        }

        parsedRecords.append(
          RawJournalRecord(
            sequence: index + 1,
            type: type,
            rawLine: lineData,
            eventName: eventName,
            checkpointIdentifier: checkpointID,
            checkpointPhase: checkpointPhase,
            checkpointEvidenceDigest: checkpointDigest,
            completionOutcome: outcome,
            planDigest: recordPlanDigest
          )
        )
      }
      records = parsedRecords

      // Cross-validate non-empty journal through TrustCore as well so every
      // digest, pairing, and ordering invariant agrees with downstream readers.
      _ = try AppleInstallerTrustCore().validateEngineTranscript(rawData)
    }

    private struct JournalEnvelope<P: Encodable>: Encodable {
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

    private func appendEnvelope<Payload: Encodable>(type: String, payload: Payload) throws {
      let nextSeq = records.count + 1
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
      encoder.keyEncodingStrategy = .convertToSnakeCase
      let lineBody = try encoder.encode(
        JournalEnvelope(payload: payload, schemaVersion: 1, sequence: nextSeq, type: type)
      )
      guard lineBody.count + 1 <= Self.maximumLineBytes else {
        throw NativeStage1JournalError.corruptJournal("journal line exceeds 64 KiB limit")
      }
      var lineWithNewline = lineBody
      lineWithNewline.append(0x0A)

      let fd = Darwin.open(journalURL.path, O_WRONLY | O_APPEND | O_NOFOLLOW | O_CLOEXEC)
      guard fd >= 0 else {
        throw NativeStage1JournalError.ioFailed(operation: "open(append journal)", errno: errno)
      }
      defer { Darwin.close(fd) }
      var st = stat()
      guard fstat(fd, &st) == 0,
        (st.st_mode & S_IFMT) == S_IFREG,
        st.st_uid == expectedOwner,
        st.st_mode & 0o077 == 0,
        Int(st.st_size) + lineWithNewline.count <= Self.maximumJournalBytes
      else {
        throw NativeStage1JournalError.unsafeJournalPath(journalURL.path)
      }
      try PayloadZIPArchive.writeAll(fd: fd, data: lineWithNewline)
      guard fsync(fd) == 0 else {
        throw NativeStage1JournalError.ioFailed(operation: "fsync(journal)", errno: errno)
      }

      // Decode metadata fields from lineBody for raw record bookkeeping.
      let obj = (try? JSONSerialization.jsonObject(with: lineBody) as? [String: Any]) ?? [:]
      let p = (obj["payload"] as? [String: Any]) ?? [:]
      records.append(
        RawJournalRecord(
          sequence: nextSeq,
          type: type,
          rawLine: lineBody,
          eventName: type == "event" ? p["name"] as? String : nil,
          checkpointIdentifier: type == "checkpoint" ? p["identifier"] as? String : nil,
          checkpointPhase: type == "checkpoint" ? p["phase"] as? String : nil,
          checkpointEvidenceDigest: type == "checkpoint" ? p["evidence_digest"] as? String : nil,
          completionOutcome: type == "completion" ? p["outcome"] as? String : nil,
          planDigest: p["plan_digest"] as? String
        )
      )
    }

    private func writeAtomicPrivateFile(_ data: Data, to destinationURL: URL) throws {
      let parent = destinationURL.deletingLastPathComponent()
      // Use the canonical `<journal>.<suffix>.new` companion naming convention
      // (matching `omarchy_contract.py:314`) so an interrupted checkpoint write
      // during retryable Stage 3 never leaves a leading-dot entry that blocks
      // `UncommittedAPFSJournalReconciler.scanJournalDirectory`, while at
      // record 4 (`apfs_preparation_started`) `hasOtherCompanion` still keeps
      // the ambiguous journal fail-closed.
      let tmpURL = URL(fileURLWithPath: "\(destinationURL.path).new", isDirectory: false)
      if Darwin.unlink(tmpURL.path) != 0 && errno != ENOENT {
        throw NativeStage1JournalError.ioFailed(
          operation: "unlink(stale evidence tmp)", errno: errno)
      }
      let fd = Darwin.open(
        tmpURL.path,
        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
        0o600
      )
      guard fd >= 0 else {
        throw NativeStage1JournalError.ioFailed(operation: "open(evidence tmp)", errno: errno)
      }
      var committed = false
      defer {
        if !committed {
          _ = Darwin.unlink(tmpURL.path)
        }
      }
      do {
        guard fchmod(fd, 0o600) == 0 else {
          throw NativeStage1JournalError.ioFailed(operation: "fchmod(evidence)", errno: errno)
        }
        try PayloadZIPArchive.writeAll(fd: fd, data: data)
        guard fsync(fd) == 0 else {
          throw NativeStage1JournalError.ioFailed(operation: "fsync(evidence)", errno: errno)
        }
        Darwin.close(fd)
      } catch {
        Darwin.close(fd)
        throw error
      }
      guard Darwin.rename(tmpURL.path, destinationURL.path) == 0 else {
        throw NativeStage1JournalError.ioFailed(operation: "rename(evidence)", errno: errno)
      }
      committed = true
      try fsyncDirectory(at: parent)
    }

    private func readPrivateRegularFile(at url: URL, maximumBytes: Int) throws -> Data {
      let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
      guard fd >= 0 else {
        throw NativeStage1JournalError.ioFailed(
          operation: "open(\(url.lastPathComponent))", errno: errno)
      }
      defer { Darwin.close(fd) }
      var st = stat()
      guard fstat(fd, &st) == 0,
        (st.st_mode & S_IFMT) == S_IFREG,
        st.st_uid == expectedOwner,
        st.st_mode & 0o077 == 0,
        st.st_size >= 0,
        st.st_size <= Int64(maximumBytes)
      else {
        throw NativeStage1JournalError.unsafeJournalPath(url.path)
      }
      if st.st_size == 0 { return Data() }
      let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
      guard let data = try handle.readToEnd(), data.count == Int(st.st_size) else {
        throw NativeStage1JournalError.ioFailed(
          operation: "read(\(url.lastPathComponent))", errno: EIO)
      }
      return data
    }

    private func fsyncDirectory(at directoryURL: URL) throws {
      let fd = Darwin.open(
        directoryURL.path,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard fd >= 0 else {
        throw NativeStage1JournalError.ioFailed(operation: "open(dir)", errno: errno)
      }
      defer { Darwin.close(fd) }
      guard fsync(fd) == 0 else {
        throw NativeStage1JournalError.ioFailed(operation: "fsync(dir)", errno: errno)
      }
    }
  }

  /// Writes `asahi/installer.log` on the ESP with the exact 4
  /// `New partition: Partition(...)` entries required by
  /// `OmarchyRemovalRecognition.swift:928-1018`.
  public enum InstallerRemovalLogWriter {
    public struct PartitionEntry: Equatable, Sendable {
      public let name: String
      public let offsetBytes: UInt64
      public let sizeBytes: UInt64
      public let contentType: String
      public let uuid: String

      public init(
        name: String,
        offsetBytes: UInt64,
        sizeBytes: UInt64,
        contentType: String,
        uuid: String
      ) {
        self.name = name
        self.offsetBytes = offsetBytes
        self.sizeBytes = sizeBytes
        self.contentType = contentType
        self.uuid = uuid
      }
    }

    public static func render(
      partitions: [PartitionEntry],
      notes: [String] = []
    ) -> Data {
      var lines = [String]()
      lines.reserveCapacity(partitions.count + notes.count + 1)
      lines.append("Omarchy native Swift Stage 1 installation log")
      for entry in partitions {
        lines.append(
          "New partition: Partition(name='\(entry.name)', offset=\(entry.offsetBytes), size=\(entry.sizeBytes), free=False, type='\(entry.contentType)', uuid='\(entry.uuid)')"
        )
      }
      for note in notes where !note.isEmpty {
        lines.append(note)
      }
      return Data((lines.joined(separator: "\n") + "\n").utf8)
    }

    public static func write(
      partitions: [PartitionEntry],
      notes: [String] = [],
      underESPRoot espRoot: URL,
      fsyncFile: (Int32) -> Int32 = { Darwin.fsync($0) }
    ) throws -> URL {
      let asahiDir = espRoot.appendingPathComponent("asahi", isDirectory: true)
      try PayloadZIPArchive.ensureDirectoryHierarchy(at: asahiDir, mode: 0o755)
      let logURL = asahiDir.appendingPathComponent("installer.log", isDirectory: false)
      let tmpURL = asahiDir.appendingPathComponent(
        ".installer.log.tmp.\(UUID().uuidString.lowercased())",
        isDirectory: false
      )
      let bytes = render(partitions: partitions, notes: notes)
      let fd = Darwin.open(
        tmpURL.path,
        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
        0o644
      )
      guard fd >= 0 else {
        throw NativeStage1JournalError.ioFailed(operation: "open(installer.log)", errno: errno)
      }
      var committed = false
      defer {
        if !committed {
          _ = Darwin.unlink(tmpURL.path)
        }
      }
      do {
        if fchmod(fd, 0o644) != 0 {
          let err = errno
          // FAT32/msdosfs mounts may reject POSIX chmod with EPERM/ENOTSUP/EINVAL.
          if ![EPERM, ENOTSUP, EINVAL].contains(err) {
            throw NativeStage1JournalError.ioFailed(operation: "fchmod(installer.log)", errno: err)
          }
        }
        try PayloadZIPArchive.writeAll(fd: fd, data: bytes)
        guard fsyncFile(fd) == 0 else {
          throw NativeStage1JournalError.ioFailed(operation: "fsync(installer.log)", errno: errno)
        }
        Darwin.close(fd)
      } catch {
        Darwin.close(fd)
        throw error
      }
      guard Darwin.rename(tmpURL.path, logURL.path) == 0 else {
        throw NativeStage1JournalError.ioFailed(operation: "rename(installer.log)", errno: errno)
      }
      committed = true
      let dirFD = Darwin.open(asahiDir.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      guard dirFD >= 0 else {
        throw NativeStage1JournalError.ioFailed(operation: "open(asahi dir)", errno: errno)
      }
      defer { Darwin.close(dirFD) }
      if fsyncFile(dirFD) != 0 {
        let err = errno
        // FAT32/msdosfs directory fsync can return EINVAL/ENOTSUP; propagate real I/O errors.
        if ![EINVAL, ENOTSUP].contains(err) {
          throw NativeStage1JournalError.ioFailed(
            operation: "fsync(asahi dir)", errno: err)
        }
      }
      return logURL
    }
  }
#endif
