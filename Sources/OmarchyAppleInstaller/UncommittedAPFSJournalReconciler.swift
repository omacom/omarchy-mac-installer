#if os(macOS)
  import Darwin
  import Foundation

  /// Reconciles uncommitted `apfs_preparation_started` execution journals
  /// across both the current binding and historical cross-version bindings
  /// (for example, an interrupted `v2.4.2` journal whose `bindingDigest`
  /// differs after upgrading the installer or catalog) left behind when
  /// `diskutil apfs resizeContainer` (e.g. `-69716: Storage system verify or
  /// repair failed`) or `addPartition` failed without changing the visible
  /// partition table or leaving trapped APFS space.
  ///
  /// Discovery inspects `execution-journals/` strictly read-only (`O_RDONLY`,
  /// `O_NOFOLLOW`, `O_NONBLOCK`), preserving original file timestamps until
  /// classification completes. Historical empty (0-byte) and 1–3 record
  /// read-only transcripts are preserved untouched. Eligible 4-record
  /// uncommitted `apfs_preparation_started` journals (and their optional
  /// `.performance.jsonl` timing logs) are retired into
  /// `retired-execution-journals/` only when every guard holds simultaneously:
  /// 1. The journal is a well-formed, owner-only 4-line transcript that passes
  ///    full `EngineTranscriptDecoder` validation (including `inspection`,
  ///    `inventory`, `layout_digest`, `plan_digest` recomputation, and
  ///    inventory-to-plan matching), ends at `apfs_preparation_started` for an
  ///    admitted `resize` or `free` plan on this exact device and store (and,
  ///    for the current binding, this exact `planDigest`), and has no
  ///    unexpected companion files (only `<journal>.performance.jsonl` is
  ///    allowed).
  /// 2. No active APFS preparation mutation (`diskutil apfs resizeContainer`,
  ///    `diskutil addPartition`, or `diskutil apfs updatePreboot`) is running
  ///    (and process inspection succeeds with no unreadable `(diskutil)`),
  ///    verified both before and after reading the live disk snapshot.
  /// 3. The live disk snapshot still has the untouched 3-partition macOS frame
  ///    (`Apple_APFS_ISC`, macOS `Apple_APFS`, `Apple_APFS_Recovery`) on the
  ///    plan's exact store, with `CapacityCeiling == size` (zero trapped APFS
  ///    space), no interrupted tight-notch recovery checkpoint, and exact
  ///    pre-mutation geometry matching each journaled plan (`macOS.end ==
  ///    plan.offset + plan.length` for `resize`, `macOS.end == plan.offset` and
  ///    `plan.offset + plan.length <= recovery.offset` for `free`).
  ///
  /// Note on scope: visible disk geometry cannot rule out internal APFS or
  /// Preboot side effects from an earlier failed `diskutil` call; instead,
  /// verifying the untouched partition layout, equal APFS container ceiling,
  /// and absence of active resizes ensures retrying `prepare_target` cannot
  /// double-shrink an already-shrunk container or collide with a created stub,
  /// while `diskutil`'s own pre-resize verification still guards internal APFS
  /// health.
  ///
  /// Retirement moves optional `.performance.jsonl` timing logs first so any
  /// failure before the primary `.jsonl` `renameat` leaves the primary journal
  /// active in `execution-journals/`. Moving the primary `.jsonl` via `renameat`
  /// is the commit point; if a subsequent `fsync` fails, the error aborts the
  /// current submission without invoking the executor (note that the primary
  /// journal has already been moved out of `execution-journals/` in the
  /// filesystem namespace).
  ///
  /// Positively verified clean or checkpointed resume states for the current
  /// binding (alongside only empty or 1–3 record no-mutation historical
  /// transcripts) return `.notApplicable`. Confirmed intact uncommitted
  /// `apfs_preparation_started` journals for the current binding that fail live
  /// verification return `.leftInPlace` (preserving recovery markers; the
  /// engine's `validate_stage1_resume` deterministically rejects them with
  /// `AmbiguousMutationState` before any disk operation). Ambiguous, mutating
  /// (completed APFS checkpoint, interrupted stub/ESP, completed install),
  /// unverifiable, corrupted, truncated, or unsafe historical journals — as
  /// well as unverifiable current journals — throw so the helper terminates
  /// submission without retiring files, clearing recovery markers, or invoking
  /// the executor.
  enum UncommittedAPFSJournalReconciler {
    enum CandidateKind: String, Equatable, Sendable {
      case resize
      case free
    }

    struct ParsedJournal: Equatable, Sendable {
      let planDigest: String
      let deviceIdentifier: String
      let storeIdentifier: String
      let candidateKind: CandidateKind
      let sourceIdentifier: String
      let offsetBytes: UInt64
      let lengthBytes: UInt64
    }

    /// Classification of a historical (cross-version / different-binding) v1
    /// execution journal discovered under `execution-journals/*.jsonl`.
    enum HistoricalJournalClassification: Equatable, Sendable {
      /// Verified 0-byte owner-only regular file with no non-performance
      /// companions. Preserved untouched.
      case empty
      /// Verified 1–3 record read-only transcript (`inspection`, `inventory`,
      /// `plan`) with no mutation events and no non-performance companions.
      /// Preserved untouched.
      case readOnlyPrefix(recordCount: Int)
      /// Verified 4-record `resize` or `free` transcript ending at
      /// `apfs_preparation_started` for this device and store, with no
      /// non-performance companions; eligible for live untouched-disk checks
      /// and atomic retirement.
      case reconcilableUncommittedAPFS(ParsedJournal)
      /// Verified 4-record `apfs_preparation_started` transcript that cannot be
      /// retired safely (orphaned companion evidence, device/store mismatch, or
      /// failed live disk/safety verification). Fails closed retaining evidence.
      case ambiguousUncommittedAPFS
      /// Valid transcript that completed the `apfs-target-prepared` checkpoint
      /// before starting stub/ESP writes. Fails closed retaining evidence.
      case completedAPFSCheckpoint
      /// Valid transcript that progressed into stub/ESP installation, recovery
      /// handoff, existing-install removal, repair, or completion. Fails closed
      /// retaining evidence.
      case interruptedOrCompletedMutation
      /// Truncated, corrupted, forged, invalid-stage, symlinked, bad-mode,
      /// oversized, or otherwise unverifiable journal/companion state. Fails
      /// closed retaining evidence.
      case corruptOrUnsafe
    }

    struct HistoricalJournalEntry: Equatable, Sendable {
      let formatVersion: Int
      let filename: String
      let bindingHex: String
      let isCurrentBinding: Bool
      let hasPerformanceCompanion: Bool
      let hasOtherCompanion: Bool
      let classification: HistoricalJournalClassification
    }

    enum LegacyJournalScanResult: Equatable, Sendable {
      case absent
      case scanned([HistoricalJournalEntry])
      case unsafeDirectoryOrEntries
    }

    enum Outcome: Equatable, Sendable {
      /// No uncommitted `apfs_preparation_started` journal needed retirement:
      /// journal is absent, a clean 0-byte initial file, a read-only 1–3 record
      /// transcript, or a positively verified current-binding checkpointed or
      /// completed resume (with any historical journals preserved as empty or
      /// 1–3 record no-mutation transcripts).
      case notApplicable
      /// A decoder-verified uncommitted `apfs_preparation_started` journal
      /// exists for the current package, but live safety/disk verification or
      /// an orphaned companion file prevented retirement. Callers must preserve
      /// recovery markers (`trapped-space-observation.json`,
      /// `interrupted-tight-notch.json`, `last-install-boot-session`).
      case leftInPlace
      /// One or more uncommitted `apfs_preparation_started` journals (current
      /// and/or historical cross-version bindings, plus optional
      /// `.performance.jsonl` companions) were retired into
      /// `retired-execution-journals/`.
      case reconciled
    }

    struct JournalIdentity: Equatable, Sendable {
      let dev: dev_t
      let ino: ino_t
      let size: off_t
    }

    private struct CandidateRead: Equatable {
      let filename: String
      let bindingHex: String
      let transcript: Data
      let identity: JournalIdentity
      let hasPerformanceCompanion: Bool
      let performanceIdentity: JournalIdentity?
      let performanceDigest: String?
      let hasOtherCompanion: Bool
    }

    private struct DirectoryEntryRead: Equatable {
      let filename: String
      let bindingHex: String
      let isEmptyFile: Bool
      let fileIdentity: JournalIdentity?
      let candidate: CandidateRead?
      let hasPerformanceCompanion: Bool
      let performanceIdentity: JournalIdentity?
      let performanceDigest: String?
      let hasUnsafePerformanceCompanion: Bool
      let hasOtherCompanion: Bool
      let isUnsafe: Bool
    }

    private struct PendingRetiredEntry: Codable, Equatable, Sendable {
      let filename: String
      let primaryDigest: String
      let hasPerformanceCompanion: Bool
      let performanceSize: Int64?
      let performanceDigest: String?
    }

    private struct PendingJournalRetirement: Codable, Equatable, Sendable {
      let format: Int
      let archiveDirectoryName: String
      let entries: [PendingRetiredEntry]
    }

    private enum DirectoryScanResult {
      case absent
      case scanned([DirectoryEntryRead])
      case unsafeOrUnreadable
    }

    private struct ReconcilableCandidate {
      let read: CandidateRead
      let parsed: ParsedJournal
      let isCurrentBinding: Bool
    }

    enum RetirementError: Error, Equatable {
      case unsafeOrUnverifiableJournal
      case ambiguousHistoricalJournal
      case mutatingHistoricalJournal
      case unsafeWorkingDirectory
      case unsafeJournalDirectory
      case journalChangedBeforeRename
      case unsafePerformanceCompanion
      case archiveCreationFailed
      case renameFailed(Int32)
      case syncFailed(Int32)
    }

    /// Matches `PinnedAsahiEngineExecutor.maximumTranscriptBytes` (4 MiB).
    static let maximumTranscriptBytes: Int64 = 4 * 1024 * 1024
    /// Matches `RecoveryAccountHandoff.discover`'s directory cardinality cap.
    static let maximumScannedJournals = 128
    static let legacyJournalFormatVersion = 1
    static let performanceCompanionSuffix = ".performance.jsonl"
    static let pendingRetirementFileName = "pending-journal-reconciliation.json"
    private static let maximumPendingMarkerBytes: Int64 = 131_072

    /// Performs a strictly read-only, timestamp-preserving discovery and
    /// classification of all v1 `execution-journals/*.jsonl` files in
    /// `workingDirectory`.
    static func discoverLegacyJournals(
      in workingDirectory: URL,
      expectedDeviceIdentifier: String,
      expectedStoreIdentifier: String,
      currentBindingDigest: String? = nil,
      expectedOwner: uid_t = geteuid()
    ) -> LegacyJournalScanResult {
      let journalsDir = workingDirectory.appendingPathComponent(
        "execution-journals",
        isDirectory: true
      )
      let currentFilename = currentBindingDigest.flatMap {
        EngineJournalLocator.journalURL(
          workingDirectory: workingDirectory,
          bindingDigest: $0
        )?.lastPathComponent
      }

      switch scanJournalDirectory(in: journalsDir, expectedOwner: expectedOwner) {
      case .absent:
        return .absent
      case .unsafeOrUnreadable:
        return .unsafeDirectoryOrEntries
      case .scanned(let entries):
        let records = entries.map { entry in
          let classification = classifyHistoricalEntry(
            entry,
            expectedDeviceIdentifier: expectedDeviceIdentifier,
            expectedStoreIdentifier: expectedStoreIdentifier
          )
          return HistoricalJournalEntry(
            formatVersion: legacyJournalFormatVersion,
            filename: entry.filename,
            bindingHex: entry.bindingHex,
            isCurrentBinding: entry.filename == currentFilename,
            hasPerformanceCompanion: entry.hasPerformanceCompanion,
            hasOtherCompanion: entry.hasOtherCompanion,
            classification: classification
          )
        }
        return .scanned(records)
      }
    }

    static func reconcileIfUnchanged(
      package: ImportedEngineHandoffPackage,
      workingDirectory: URL,
      disks: any RemovalDiskOperating,
      expectedOwner: uid_t = geteuid(),
      retireOverride: ((URL, String, [URL]) throws -> Void)? = nil,
      synchronize: ((Int32, String) throws -> Void)? = nil,
      beforeRetirement: (() throws -> Void)? = nil,
      beforeFirstMove: (() throws -> Void)? = nil,
      afterCompanionMove: ((Int, String) throws -> Void)? = nil,
      afterMoveIndex: ((Int, String) throws -> Void)? = nil
    ) throws -> Outcome {
      guard
        let journalURL = EngineJournalLocator.journalURL(
          workingDirectory: workingDirectory,
          bindingDigest: package.bindingDigest
        )
      else {
        return .notApplicable
      }

      let syncDirectory = synchronize ?? Self.defaultSynchronizeDirectory
      let finalizedPending = try finalizePendingRetirementIfPresent(
        in: workingDirectory,
        expectedOwner: expectedOwner,
        synchronize: syncDirectory
      )

      let journalsDir = workingDirectory.appendingPathComponent(
        "execution-journals",
        isDirectory: true
      )
      let currentFilename = journalURL.lastPathComponent

      let scannedEntries: [DirectoryEntryRead]
      switch scanJournalDirectory(in: journalsDir, expectedOwner: expectedOwner) {
      case .absent:
        return finalizedPending ? .reconciled : .notApplicable
      case .unsafeOrUnreadable:
        // Never clear recovery markers or invoke the executor when the journal
        // directory, entry naming, or companion state cannot be verified (e.g.
        // symlink, bad mode, readdir error, non-canonical file, or orphaned
        // evidence).
        throw RetirementError.unsafeOrUnverifiableJournal
      case .scanned(let entries):
        scannedEntries = entries
      }

      if scannedEntries.isEmpty {
        return finalizedPending ? .reconciled : .notApplicable
      }

      // Phase 1: classify every discovered journal purely read-only without
      // touching any file or mutating timestamps. Any corrupt, unsafe,
      // mutating, or non-reconcilable historical journal fails closed before
      // any retirement is attempted.
      var currentLeftInPlace = false
      var reconcilableCurrent: ReconcilableCandidate?
      var reconcilableHistorical = [ReconcilableCandidate]()
      var historicalFailure: RetirementError?

      for entry in scannedEntries {
        if entry.hasUnsafePerformanceCompanion {
          throw RetirementError.unsafePerformanceCompanion
        }
        if entry.isUnsafe {
          throw RetirementError.unsafeOrUnverifiableJournal
        }

        if entry.filename == currentFilename {
          if entry.isEmptyFile {
            if entry.hasOtherCompanion {
              throw RetirementError.unsafeOrUnverifiableJournal
            }
            continue
          }
          guard let read = entry.candidate,
            let envelopes = decodeExactNewlineTranscript(read.transcript)
          else {
            // Truncated (e.g. partial 5th checkpoint line), malformed, or forged
            // transcripts are unverifiable: fail closed at the helper boundary.
            throw RetirementError.unsafeOrUnverifiableJournal
          }
          if isConfirmedCleanOrCheckpointedResume(
            envelopes,
            hasOtherCompanion: read.hasOtherCompanion
          ) {
            continue
          }
          if read.hasOtherCompanion {
            guard isConfirmedUncommittedAPFS(envelopes) else {
              throw RetirementError.unsafeOrUnverifiableJournal
            }
            currentLeftInPlace = true
            continue
          }
          if let parsed = extractReconcilableAPFSPlan(
            envelopes,
            expectedPlanDigest: package.planDigest,
            expectedDeviceIdentifier: package.deviceIdentifier,
            expectedStoreIdentifier: package.storeIdentifier
          ) {
            reconcilableCurrent = ReconcilableCandidate(
              read: read,
              parsed: parsed,
              isCurrentBinding: true
            )
          } else if isConfirmedUncommittedAPFS(envelopes) {
            // Confirmed uncommitted resize/free apfs_preparation_started
            // journal whose plan digest or device/store identifiers do not
            // match this submission stays in place for engine rejection.
            currentLeftInPlace = true
          } else {
            throw RetirementError.unsafeOrUnverifiableJournal
          }
        } else {
          let classification = classifyHistoricalEntry(
            entry,
            expectedDeviceIdentifier: package.deviceIdentifier,
            expectedStoreIdentifier: package.storeIdentifier
          )
          switch classification {
          case .empty, .readOnlyPrefix:
            // Preserve empty and 1–3 record no-mutation historical transcripts
            // untouched along with their original timestamps.
            continue
          case .reconcilableUncommittedAPFS(let parsed):
            guard let read = entry.candidate else {
              throw RetirementError.unsafeOrUnverifiableJournal
            }
            reconcilableHistorical.append(
              ReconcilableCandidate(
                read: read,
                parsed: parsed,
                isCurrentBinding: false
              )
            )
          case .ambiguousUncommittedAPFS:
            if historicalFailure == nil {
              historicalFailure = .ambiguousHistoricalJournal
            }
          case .completedAPFSCheckpoint, .interruptedOrCompletedMutation:
            if historicalFailure == nil || historicalFailure == .ambiguousHistoricalJournal {
              historicalFailure = .mutatingHistoricalJournal
            }
          case .corruptOrUnsafe:
            throw RetirementError.unsafeOrUnverifiableJournal
          }
        }
      }

      if let historicalFailure {
        throw historicalFailure
      }

      let allReconcilable =
        reconcilableHistorical + (reconcilableCurrent.map { [$0] } ?? [])
      guard !allReconcilable.isEmpty else {
        if currentLeftInPlace {
          return .leftInPlace
        }
        return finalizedPending ? .reconciled : .notApplicable
      }

      // Phase 2: live process and disk verification before retiring anything.
      let hasHistoricalReconcilable = !reconcilableHistorical.isEmpty
      guard !disks.hasActiveAPFSPreparationProcess() else {
        if hasHistoricalReconcilable {
          throw RetirementError.ambiguousHistoricalJournal
        }
        return .leftInPlace
      }

      let snapshot: RemovalSnapshot
      do {
        snapshot = try disks.snapshot()
      } catch {
        if hasHistoricalReconcilable {
          throw RetirementError.ambiguousHistoricalJournal
        }
        return .leftInPlace
      }

      for candidate in reconcilableHistorical {
        guard snapshotProvesUntouchedLayout(snapshot, for: candidate.parsed, disks: disks) else {
          throw RetirementError.ambiguousHistoricalJournal
        }
      }
      if let current = reconcilableCurrent {
        guard snapshotProvesUntouchedLayout(snapshot, for: current.parsed, disks: disks) else {
          return .leftInPlace
        }
      }

      // Re-verify no active APFS preparation mutation started while reading the
      // disk snapshot.
      guard !disks.hasActiveAPFSPreparationProcess() else {
        if hasHistoricalReconcilable {
          throw RetirementError.ambiguousHistoricalJournal
        }
        return .leftInPlace
      }

      // If the current binding itself must stay in place for deterministic
      // engine refusal, leave historical journals untouched as well so every
      // piece of evidence stays intact.
      if currentLeftInPlace {
        return .leftInPlace
      }

      if let beforeRetirement {
        try beforeRetirement()
      }

      // Phase 3: atomic, durably retryable retirement bound to the complete
      // Phase 1 directory snapshot.
      let candidatesToRetire = allReconcilable.map(\.read)
      let removalName = "reconciled-\(UUID().uuidString)"
      if let retireOverride {
        let files = try verifySnapshotForOverride(
          expectedSnapshot: scannedEntries,
          candidates: candidatesToRetire,
          in: journalsDir,
          expectedOwner: expectedOwner
        )
        try retireOverride(workingDirectory, removalName, files)
        return .reconciled
      }

      try retireJournalsAtomically(
        expectedSnapshot: scannedEntries,
        candidates: candidatesToRetire,
        workingDirectory: workingDirectory,
        removalName: removalName,
        expectedOwner: expectedOwner,
        synchronize: syncDirectory,
        beforeFirstMove: beforeFirstMove,
        afterCompanionMove: afterCompanionMove,
        afterMoveIndex: afterMoveIndex
      )
      return .reconciled
    }

    /// Validates `transcript` with the full `EngineTranscriptDecoder` contract
    /// (inspection, inventory, layout digest, recomputed plan digest, and
    /// inventory-to-plan matching) and then enforces the strict 4-line
    /// `apfs_preparation_started` shape for this exact admitted `resize` or
    /// `free` plan.
    static func parseUncommittedAPFSJournal(
      _ transcript: Data,
      expectedPlanDigest: String,
      expectedDeviceIdentifier: String,
      expectedStoreIdentifier: String
    ) -> ParsedJournal? {
      guard let envelopes = decodeExactNewlineTranscript(transcript) else {
        return nil
      }
      return extractReconcilableAPFSPlan(
        envelopes,
        expectedPlanDigest: expectedPlanDigest,
        expectedDeviceIdentifier: expectedDeviceIdentifier,
        expectedStoreIdentifier: expectedStoreIdentifier
      )
    }

    private static func decodeExactNewlineTranscript(_ transcript: Data)
      -> [EngineContractEnvelope]?
    {
      guard transcript.last == 0x0A else { return nil }
      let rawLines = transcript.split(separator: 0x0A, omittingEmptySubsequences: false).dropLast()
      guard !rawLines.isEmpty, rawLines.allSatisfy({ !$0.isEmpty }) else { return nil }
      guard let envelopes = try? EngineTranscriptDecoder().decode(transcript),
        envelopes.count == rawLines.count
      else {
        return nil
      }
      return envelopes
    }

    private struct EngineStageSpec {
      let event: String
      let checkpoint: String
      let phase: String
      let retryableBeforeCheckpoint: Bool
    }

    /// Mirrors `omarchy_stage1.STAGES`, `omarchy_stage1.REPLACE_STAGES`, and
    /// `omarchy_repair.REPAIR_STAGES` verbatim.
    private static func stageSequence(for candidateKind: String) -> (
      stages: [EngineStageSpec], completionOutcome: String
    )? {
      let baseInstallStages: [EngineStageSpec] = [
        EngineStageSpec(
          event: "apfs_preparation_started",
          checkpoint: "apfs-target-prepared",
          phase: "apfs_preparation",
          retryableBeforeCheckpoint: false
        ),
        EngineStageSpec(
          event: "stub_and_esp_started",
          checkpoint: "stub-and-esp-installed",
          phase: "stub_and_esp",
          retryableBeforeCheckpoint: false
        ),
        EngineStageSpec(
          event: "recovery_handoff_started",
          checkpoint: "recovery-handoff-prepared",
          phase: "awaiting_recovery",
          retryableBeforeCheckpoint: true
        ),
      ]
      switch candidateKind {
      case "resize", "free":
        return (baseInstallStages, "awaiting_recovery")
      case "replace":
        return (
          [
            EngineStageSpec(
              event: "existing_removal_started",
              checkpoint: "existing-install-removed",
              phase: "existing_removal",
              retryableBeforeCheckpoint: false
            )
          ] + baseInstallStages,
          "awaiting_recovery"
        )
      case "repair":
        return (
          [
            EngineStageSpec(
              event: "existing_install_validation_started",
              checkpoint: "existing-install-validated",
              phase: "preflight",
              retryableBeforeCheckpoint: true
            ),
            EngineStageSpec(
              event: "repair_content_write_started",
              checkpoint: "repair-content-written",
              phase: "stub_and_esp",
              retryableBeforeCheckpoint: false
            ),
            EngineStageSpec(
              event: "repair_readback_validation_started",
              checkpoint: "repair-content-validated",
              phase: "awaiting_recovery",
              retryableBeforeCheckpoint: true
            ),
            EngineStageSpec(
              event: "repair_boot_policy_authorization_started",
              checkpoint: "repair-boot-policy-authorized",
              phase: "boot_policy",
              retryableBeforeCheckpoint: true
            ),
          ],
          "installed"
        )
      default:
        return nil
      }
    }

    private struct StageSequenceEvaluation {
      let candidateKind: String
      let stageIndex: Int
      let stageStarted: Bool
      let currentStageRetryable: Bool
      let completedOutcome: String?
    }

    private static func evaluateStageSequence(
      _ envelopes: [EngineContractEnvelope]
    ) -> StageSequenceEvaluation? {
      guard envelopes.count >= 4,
        case .inspection = envelopes[0].message,
        case .inventory = envelopes[1].message,
        case .plan(let plan) = envelopes[2].message,
        let spec = stageSequence(for: plan.candidateKind)
      else {
        return nil
      }

      var stageIndex = 0
      var stageStarted = false
      var completedOutcome: String?

      for envelope in envelopes.dropFirst(3) {
        // Nothing may appear after a completion record.
        if completedOutcome != nil {
          return nil
        }
        switch envelope.message {
        case .inspection, .inventory, .plan:
          return nil
        case .event(let event):
          guard stageIndex < spec.stages.count,
            !stageStarted,
            event.planDigest == plan.planDigest,
            event.name == spec.stages[stageIndex].event
          else {
            return nil
          }
          stageStarted = true
        case .checkpoint(let checkpoint):
          guard stageIndex < spec.stages.count,
            stageStarted,
            checkpoint.planDigest == plan.planDigest,
            checkpoint.identifier == spec.stages[stageIndex].checkpoint,
            checkpoint.phase == spec.stages[stageIndex].phase
          else {
            return nil
          }
          stageStarted = false
          stageIndex += 1
        case .completion(let completion):
          guard completion.planDigest == plan.planDigest,
            completion.outcome == spec.completionOutcome,
            !stageStarted,
            stageIndex == spec.stages.count
          else {
            return nil
          }
          completedOutcome = completion.outcome
        }
      }

      let retryable = stageStarted ? spec.stages[stageIndex].retryableBeforeCheckpoint : true
      return StageSequenceEvaluation(
        candidateKind: plan.candidateKind,
        stageIndex: stageIndex,
        stageStarted: stageStarted,
        currentStageRetryable: retryable,
        completedOutcome: completedOutcome
      )
    }

    /// Positively identifies journals that are valid for normal execution/resume
    /// under `omarchy_stage1.validate_stage1_resume` and `omarchy_repair.run_repair`:
    /// - Read-only 1–3 record journals (`inspection`, `inventory`, `plan`) with
    ///   no mutation events and no non-performance companion files.
    /// - Ordered candidate-specific stage sequences where every checkpoint has
    ///   its preceding intent event, every uncheckpointed started stage is
    ///   explicitly `retryableBeforeCheckpoint`, and any `completion` record
    ///   matches the candidate's expected outcome with all required checkpoints
    ///   recorded.
    private static func isConfirmedCleanOrCheckpointedResume(
      _ envelopes: [EngineContractEnvelope],
      hasOtherCompanion: Bool
    ) -> Bool {
      if envelopes.count <= 3 {
        let readOnly = envelopes.allSatisfy {
          switch $0.message {
          case .inspection, .inventory, .plan: return true
          case .event, .checkpoint, .completion: return false
          }
        }
        return readOnly && !hasOtherCompanion
      }
      guard let evaluation = evaluateStageSequence(envelopes) else {
        return false
      }
      if evaluation.completedOutcome != nil {
        return true
      }
      return evaluation.currentStageRetryable
    }

    /// True only for a decoder-verified 4-record `resize` or `free` transcript
    /// ending in `apfs_preparation_started` (guaranteed to be rejected
    /// immediately by `validate_stage1_resume` with `AmbiguousMutationState`).
    private static func isConfirmedUncommittedAPFS(_ envelopes: [EngineContractEnvelope]) -> Bool {
      guard envelopes.count == 4,
        case .inspection = envelopes[0].message,
        case .inventory = envelopes[1].message,
        case .plan(let plan) = envelopes[2].message,
        case .event(let event) = envelopes[3].message,
        CandidateKind(rawValue: plan.candidateKind) != nil,
        event.planDigest == plan.planDigest,
        event.name == "apfs_preparation_started"
      else {
        return false
      }
      return true
    }

    private static func classifyHistoricalEntry(
      _ entry: DirectoryEntryRead,
      expectedDeviceIdentifier: String,
      expectedStoreIdentifier: String
    ) -> HistoricalJournalClassification {
      if entry.isUnsafe || entry.hasUnsafePerformanceCompanion {
        return .corruptOrUnsafe
      }
      if entry.isEmptyFile {
        return entry.hasOtherCompanion ? .corruptOrUnsafe : .empty
      }
      guard let read = entry.candidate,
        let envelopes = decodeExactNewlineTranscript(read.transcript)
      else {
        return .corruptOrUnsafe
      }

      if envelopes.count <= 3 {
        let readOnly = envelopes.allSatisfy {
          switch $0.message {
          case .inspection, .inventory, .plan: return true
          case .event, .checkpoint, .completion: return false
          }
        }
        return (readOnly && !read.hasOtherCompanion)
          ? .readOnlyPrefix(recordCount: envelopes.count)
          : .corruptOrUnsafe
      }

      if isConfirmedUncommittedAPFS(envelopes) {
        if read.hasOtherCompanion {
          return .ambiguousUncommittedAPFS
        }
        if let parsed = extractReconcilableAPFSPlan(
          envelopes,
          expectedPlanDigest: nil,
          expectedDeviceIdentifier: expectedDeviceIdentifier,
          expectedStoreIdentifier: expectedStoreIdentifier
        ) {
          return .reconcilableUncommittedAPFS(parsed)
        }
        return .ambiguousUncommittedAPFS
      }

      return classifyHistoricalPostPlanEnvelopes(envelopes)
    }

    private static func classifyHistoricalPostPlanEnvelopes(
      _ envelopes: [EngineContractEnvelope]
    ) -> HistoricalJournalClassification {
      guard let evaluation = evaluateStageSequence(envelopes) else {
        return .corruptOrUnsafe
      }
      if evaluation.candidateKind == "resize" || evaluation.candidateKind == "free",
        evaluation.stageIndex == 1,
        !evaluation.stageStarted,
        evaluation.completedOutcome == nil
      {
        return .completedAPFSCheckpoint
      }
      return .interruptedOrCompletedMutation
    }

    private static func extractReconcilableAPFSPlan(
      _ envelopes: [EngineContractEnvelope],
      expectedPlanDigest: String?,
      expectedDeviceIdentifier: String,
      expectedStoreIdentifier: String
    ) -> ParsedJournal? {
      guard envelopes.count == 4,
        case .inspection(let inspection) = envelopes[0].message,
        case .inventory = envelopes[1].message,
        case .plan(let plan) = envelopes[2].message,
        case .event(let event) = envelopes[3].message,
        inspection.support == "supported",
        inspection.deviceIdentifier == expectedDeviceIdentifier,
        expectedPlanDigest == nil || plan.planDigest == expectedPlanDigest,
        plan.deviceIdentifier == expectedDeviceIdentifier,
        plan.storeIdentifier == expectedStoreIdentifier,
        let candidateKind = CandidateKind(rawValue: plan.candidateKind),
        !plan.sourceIdentifier.isEmpty,
        plan.lengthBytes > 0,
        !plan.offsetBytes.addingReportingOverflow(plan.lengthBytes).overflow,
        event.planDigest == plan.planDigest,
        event.name == "apfs_preparation_started"
      else {
        return nil
      }

      return ParsedJournal(
        planDigest: plan.planDigest,
        deviceIdentifier: plan.deviceIdentifier,
        storeIdentifier: plan.storeIdentifier,
        candidateKind: candidateKind,
        sourceIdentifier: plan.sourceIdentifier,
        offsetBytes: plan.offsetBytes,
        lengthBytes: plan.lengthBytes
      )
    }

    /// Returns true only when `snapshot` confirms the untouched 3-partition
    /// macOS frame, equal APFS container ceiling (`CapacityCeiling == size`),
    /// no interrupted tight-notch recovery checkpoint, and exact pre-mutation
    /// geometry matching `plan`.
    static func snapshotProvesUntouchedLayout(
      _ snapshot: RemovalSnapshot,
      for plan: ParsedJournal,
      disks: any RemovalDiskOperating
    ) -> Bool {
      guard snapshot.disk == plan.storeIdentifier else { return false }
      let parts = snapshot.partitions.sorted { $0.offset < $1.offset }
      guard parts.count == 3,
        Set(parts.map(\.uuid)).count == 3,
        parts.allSatisfy({ $0.size > 0 && !$0.offset.addingReportingOverflow($0.size).overflow }),
        zip(parts, parts.dropFirst()).allSatisfy({ $0.end <= $1.offset }),
        parts[2].end <= snapshot.diskSize
      else {
        return false
      }

      let isc = parts[0]
      let macOS = parts[1]
      let recovery = parts[2]
      guard isc.type == "Apple_APFS_ISC",
        macOS.type == "Apple_APFS",
        macOS.uuid == snapshot.macOSStoreUUID,
        recovery.type == "Apple_APFS_Recovery",
        snapshot.containers.filter({
          $0.storeUUID == macOS.uuid && $0.uuid == snapshot.macOSContainerUUID
        }).count == 1
      else {
        return false
      }

      // Strictly require verified APFS container ceiling matching partition size
      // so trapped space (CapacityCeiling < size) or unreadable ceilings fail closed.
      guard let ceiling = snapshot.macOSContainerCeiling, ceiling == macOS.size else {
        return false
      }

      // Never retire a journal if an interrupted tight-notch recovery checkpoint
      // is present, mismatched, or unreadable.
      let candidateTarget = recovery.offset - macOS.offset
      guard
        disks.interruptedTightNotchState(
          macOS: macOS,
          target: candidateTarget,
          in: snapshot
        ) == .absent
      else {
        return false
      }

      let planEnd = plan.offsetBytes + plan.lengthBytes
      switch plan.candidateKind {
      case .resize:
        // Source partition must still be the running macOS APFS store, its end
        // must still equal planEnd (proving zero bytes were shrunk), and no
        // >= 1 GiB free gap may sit after it.
        guard macOS.identifier == plan.sourceIdentifier,
          macOS.offset <= plan.offsetBytes,
          macOS.end == planEnd,
          recovery.offset - macOS.end < RemovalLayout.minimumFreeSpace
        else {
          return false
        }
        return true
      case .free:
        // Match the engine's `_find_free_extent` contract: no middle partitions
        // exist (parts.count == 3), the free extent starts at the exact
        // approved offset (`macOS.end == plan.offsetBytes`), and enough
        // unallocated space remains before Recovery (`planEnd <= recovery.offset`).
        guard macOS.end == plan.offsetBytes,
          planEnd <= recovery.offset
        else {
          return false
        }
        return true
      }
    }

    private static func canonicalBindingHex(for filename: String) -> String? {
      let bytes = Array(filename.utf8)
      guard bytes.count == 70,
        filename.hasSuffix(".jsonl")
      else {
        return nil
      }
      for byte in bytes.prefix(64) {
        let isDigit = byte >= 0x30 && byte <= 0x39
        let isLowerHex = byte >= 0x61 && byte <= 0x66
        guard isDigit || isLowerHex else {
          return nil
        }
      }
      return String(filename.prefix(64))
    }

    /// Scans `directory` strictly read-only without following symlinks,
    /// verifying owner-only permissions, checking `readdir` errors via `errno`,
    /// rejecting non-canonical entries or orphaned companions, and reading each
    /// canonical `<64-hex>.jsonl` file along with its `(st_dev, st_ino, st_size)`
    /// identity without modifying any timestamps.
    private static func scanJournalDirectory(
      in directory: URL,
      expectedOwner: uid_t
    ) -> DirectoryScanResult {
      let dirFD = Darwin.open(
        directory.path,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard dirFD >= 0 else {
        return errno == ENOENT ? .absent : .unsafeOrUnreadable
      }
      defer { Darwin.close(dirFD) }

      return scanOpenJournalDirectory(
        dirFD: dirFD,
        expectedOwner: expectedOwner
      )
    }

    private static func scanOpenJournalDirectory(
      dirFD: Int32,
      expectedOwner: uid_t
    ) -> DirectoryScanResult {
      var dirStat = stat()
      guard fstat(dirFD, &dirStat) == 0,
        (dirStat.st_mode & S_IFMT) == S_IFDIR,
        dirStat.st_uid == expectedOwner,
        dirStat.st_mode & 0o077 == 0
      else {
        return .unsafeOrUnreadable
      }

      let listFD = dup(dirFD)
      guard listFD >= 0, let stream = fdopendir(listFD) else {
        if listFD >= 0 { Darwin.close(listFD) }
        return .unsafeOrUnreadable
      }
      defer { closedir(stream) }
      // `dup` shares the directory offset with `dirFD`, so always rewind before
      // reading (critical when re-scanning the same `journalsFD` across moves).
      rewinddir(stream)

      var allEntries = [String]()
      var canonicalJournals = [String: String]()  // filename -> bindingHex
      while true {
        errno = 0
        guard let entry = readdir(stream) else {
          if errno != 0 {
            return .unsafeOrUnreadable
          }
          break
        }
        let name = withUnsafeBytes(of: entry.pointee.d_name) {
          String(decoding: $0.prefix(Int(entry.pointee.d_namlen)), as: UTF8.self)
        }
        if name == "." || name == ".." { continue }
        allEntries.append(name)
        if let hex = canonicalBindingHex(for: name) {
          canonicalJournals[name] = hex
        }
      }

      guard canonicalJournals.count <= maximumScannedJournals else {
        return .unsafeOrUnreadable
      }

      var performanceCompanions = Set<String>()
      var otherCompanions = Set<String>()
      for entry in allEntries {
        if canonicalJournals[entry] != nil {
          continue
        }
        // Any non-journal entry must be a companion `<64-hex>.jsonl.<suffix>`
        // whose base journal is present. Orphaned evidence, orphaned receipts,
        // non-canonical files, or leftover rollback temp files fail closed.
        let bytes = Array(entry.utf8)
        guard bytes.count > 71, bytes[70] == 0x2E else {
          return .unsafeOrUnreadable
        }
        let base = String(decoding: bytes.prefix(70), as: UTF8.self)
        guard canonicalJournals[base] != nil else {
          return .unsafeOrUnreadable
        }
        if entry == base + performanceCompanionSuffix {
          performanceCompanions.insert(base)
        } else {
          otherCompanions.insert(base)
        }
      }

      var results = [DirectoryEntryRead]()
      results.reserveCapacity(canonicalJournals.count)
      for filename in canonicalJournals.keys.sorted() {
        let bindingHex = canonicalJournals[filename]!
        let hasPerf = performanceCompanions.contains(filename)
        let hasOther = otherCompanions.contains(filename)

        var perfIdentity: JournalIdentity?
        var perfDigest: String?
        var hasUnsafePerf = false
        if hasPerf {
          let perfFilename = filename + performanceCompanionSuffix
          let perfFD = openat(
            dirFD,
            perfFilename,
            O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
          )
          if perfFD >= 0 {
            defer { Darwin.close(perfFD) }
            var perfStat = stat()
            if fstat(perfFD, &perfStat) == 0,
              (perfStat.st_mode & S_IFMT) == S_IFREG,
              perfStat.st_uid == expectedOwner,
              perfStat.st_mode & 0o077 == 0,
              perfStat.st_size >= 0,
              perfStat.st_size <= maximumTranscriptBytes
            {
              let perfData: Data?
              if perfStat.st_size == 0 {
                perfData = Data()
              } else {
                let perfHandle = FileHandle(fileDescriptor: perfFD, closeOnDealloc: false)
                let readBytes = try? perfHandle.readToEnd()
                perfData =
                  readBytes?.count == Int(perfStat.st_size) ? readBytes : nil
              }
              if let perfData {
                perfIdentity = JournalIdentity(
                  dev: perfStat.st_dev,
                  ino: perfStat.st_ino,
                  size: perfStat.st_size
                )
                perfDigest = SHA256Digest(hashing: perfData).rawValue
              } else {
                hasUnsafePerf = true
              }
            } else {
              hasUnsafePerf = true
            }
          } else {
            hasUnsafePerf = true
          }
        }

        let fileFD = openat(dirFD, filename, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fileFD >= 0 else {
          results.append(
            DirectoryEntryRead(
              filename: filename,
              bindingHex: bindingHex,
              isEmptyFile: false,
              fileIdentity: nil,
              candidate: nil,
              hasPerformanceCompanion: hasPerf,
              performanceIdentity: perfIdentity,
              performanceDigest: perfDigest,
              hasUnsafePerformanceCompanion: hasUnsafePerf,
              hasOtherCompanion: hasOther,
              isUnsafe: true
            )
          )
          continue
        }
        defer { Darwin.close(fileFD) }

        var fileStat = stat()
        guard fstat(fileFD, &fileStat) == 0,
          (fileStat.st_mode & S_IFMT) == S_IFREG,
          fileStat.st_uid == expectedOwner,
          fileStat.st_mode & 0o077 == 0,
          fileStat.st_size >= 0,
          fileStat.st_size <= maximumTranscriptBytes
        else {
          results.append(
            DirectoryEntryRead(
              filename: filename,
              bindingHex: bindingHex,
              isEmptyFile: false,
              fileIdentity: nil,
              candidate: nil,
              hasPerformanceCompanion: hasPerf,
              performanceIdentity: perfIdentity,
              performanceDigest: perfDigest,
              hasUnsafePerformanceCompanion: hasUnsafePerf,
              hasOtherCompanion: hasOther,
              isUnsafe: true
            )
          )
          continue
        }

        let identity = JournalIdentity(
          dev: fileStat.st_dev,
          ino: fileStat.st_ino,
          size: fileStat.st_size
        )

        // A verified 0-byte regular file is a valid initial journal accepted by
        // both PinnedAsahiEngineExecutor and omarchy_contract.Journal, provided
        // no non-performance companion or unsafe performance companion exists.
        if fileStat.st_size == 0 {
          results.append(
            DirectoryEntryRead(
              filename: filename,
              bindingHex: bindingHex,
              isEmptyFile: true,
              fileIdentity: identity,
              candidate: nil,
              hasPerformanceCompanion: hasPerf,
              performanceIdentity: perfIdentity,
              performanceDigest: perfDigest,
              hasUnsafePerformanceCompanion: hasUnsafePerf,
              hasOtherCompanion: hasOther,
              isUnsafe: hasOther || hasUnsafePerf
            )
          )
          continue
        }

        let handle = FileHandle(fileDescriptor: fileFD, closeOnDealloc: false)
        guard let data = try? handle.readToEnd(),
          data.count == Int(fileStat.st_size)
        else {
          results.append(
            DirectoryEntryRead(
              filename: filename,
              bindingHex: bindingHex,
              isEmptyFile: false,
              fileIdentity: identity,
              candidate: nil,
              hasPerformanceCompanion: hasPerf,
              performanceIdentity: perfIdentity,
              performanceDigest: perfDigest,
              hasUnsafePerformanceCompanion: hasUnsafePerf,
              hasOtherCompanion: hasOther,
              isUnsafe: true
            )
          )
          continue
        }

        results.append(
          DirectoryEntryRead(
            filename: filename,
            bindingHex: bindingHex,
            isEmptyFile: false,
            fileIdentity: identity,
            candidate: CandidateRead(
              filename: filename,
              bindingHex: bindingHex,
              transcript: data,
              identity: identity,
              hasPerformanceCompanion: hasPerf,
              performanceIdentity: perfIdentity,
              performanceDigest: perfDigest,
              hasOtherCompanion: hasOther
            ),
            hasPerformanceCompanion: hasPerf,
            performanceIdentity: perfIdentity,
            performanceDigest: perfDigest,
            hasUnsafePerformanceCompanion: hasUnsafePerf,
            hasOtherCompanion: hasOther,
            isUnsafe: hasUnsafePerf
          )
        )
      }

      return .scanned(results)
    }

    private static func defaultSynchronizeDirectory(_ fd: Int32, _ label: String) throws {
      _ = label
      guard fsync(fd) == 0 else {
        throw RetirementError.syncFailed(errno)
      }
    }

    private static func isSafeArchiveDirectoryName(_ name: String) -> Bool {
      guard name.hasPrefix("reconciled-"),
        name.count > "reconciled-".count,
        name.count <= 128,
        !name.contains("/"),
        !name.contains(".."),
        name.unicodeScalars.allSatisfy({
          ($0.value >= 0x30 && $0.value <= 0x39)
            || ($0.value >= 0x41 && $0.value <= 0x5A)
            || ($0.value >= 0x61 && $0.value <= 0x7A)
            || $0 == "-" || $0 == "_"
        })
      else {
        return false
      }
      return true
    }

    private enum PendingFileState {
      case absent
      case validMatch
      case invalidOrMismatch
    }

    private static func inspectPendingFile(
      named name: String,
      in dirFD: Int32,
      expectedOwner: uid_t,
      expectedDigest: String,
      expectedSize: Int64?
    ) -> PendingFileState {
      let fd = openat(dirFD, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
      guard fd >= 0 else {
        return errno == ENOENT ? .absent : .invalidOrMismatch
      }
      defer { Darwin.close(fd) }

      var st = stat()
      guard fstat(fd, &st) == 0,
        (st.st_mode & S_IFMT) == S_IFREG,
        st.st_uid == expectedOwner,
        st.st_mode & 0o077 == 0,
        st.st_size >= 0,
        st.st_size <= maximumTranscriptBytes,
        expectedSize == nil || st.st_size == expectedSize
      else {
        return .invalidOrMismatch
      }

      let data: Data
      if st.st_size == 0 {
        data = Data()
      } else {
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
        guard let bytes = try? handle.readToEnd(),
          bytes.count == Int(st.st_size)
        else {
          return .invalidOrMismatch
        }
        data = bytes
      }
      return SHA256Digest(hashing: data).rawValue == expectedDigest
        ? .validMatch
        : .invalidOrMismatch
    }

    private static func listDirectoryNames(in dirFD: Int32) -> Set<String>? {
      let listFD = dup(dirFD)
      guard listFD >= 0, let stream = fdopendir(listFD) else {
        if listFD >= 0 { Darwin.close(listFD) }
        return nil
      }
      defer { closedir(stream) }
      rewinddir(stream)
      var names = Set<String>()
      while true {
        errno = 0
        guard let entry = readdir(stream) else {
          if errno != 0 { return nil }
          break
        }
        let name = withUnsafeBytes(of: entry.pointee.d_name) {
          String(decoding: $0.prefix(Int(entry.pointee.d_namlen)), as: UTF8.self)
        }
        if name == "." || name == ".." { continue }
        names.insert(name)
      }
      return names
    }

    private static func isValidPendingManifest(_ pending: PendingJournalRetirement) -> Bool {
      guard pending.format == 1,
        isSafeArchiveDirectoryName(pending.archiveDirectoryName),
        !pending.entries.isEmpty,
        pending.entries.count <= maximumScannedJournals
      else {
        return false
      }
      var seenFilenames = Set<String>()
      for entry in pending.entries {
        guard canonicalBindingHex(for: entry.filename) != nil,
          seenFilenames.insert(entry.filename).inserted,
          SHA256Digest(rawValue: entry.primaryDigest) != nil
        else {
          return false
        }
        if entry.hasPerformanceCompanion {
          guard let perfSize = entry.performanceSize,
            perfSize >= 0,
            perfSize <= maximumTranscriptBytes,
            let perfDigest = entry.performanceDigest,
            SHA256Digest(rawValue: perfDigest) != nil
          else {
            return false
          }
        } else {
          guard entry.performanceSize == nil, entry.performanceDigest == nil else {
            return false
          }
        }
      }
      return true
    }

    /// Verifies every manifest entry in `pending-journal-reconciliation.json`
    /// across `archiveFD` and `journalsFD`, restores any half-moved companion
    /// whose primary stayed active so pairs are never split across archives,
    /// fails closed retaining the marker on any missing/duplicated/altered
    /// file, durably unlinks the pending marker BEFORE pruning any empty
    /// archive directory, and returns whether any primary journal was retired.
    static func finalizePendingRetirementIfPresent(
      in workingDirectory: URL,
      expectedOwner: uid_t = geteuid(),
      synchronize: (Int32, String) throws -> Void = defaultSynchronizeDirectory
    ) throws -> Bool {
      let workFD = Darwin.open(
        workingDirectory.path,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard workFD >= 0 else {
        if errno == ENOENT { return false }
        throw RetirementError.unsafeWorkingDirectory
      }
      defer { Darwin.close(workFD) }

      let markerFD = openat(
        workFD,
        pendingRetirementFileName,
        O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
      )
      guard markerFD >= 0 else {
        if errno == ENOENT { return false }
        throw RetirementError.unsafeOrUnverifiableJournal
      }
      defer { Darwin.close(markerFD) }

      var workStat = stat()
      guard fstat(workFD, &workStat) == 0,
        (workStat.st_mode & S_IFMT) == S_IFDIR,
        workStat.st_uid == expectedOwner,
        workStat.st_mode & 0o077 == 0
      else {
        throw RetirementError.unsafeWorkingDirectory
      }

      var markerStat = stat()
      guard fstat(markerFD, &markerStat) == 0,
        (markerStat.st_mode & S_IFMT) == S_IFREG,
        markerStat.st_uid == expectedOwner,
        markerStat.st_mode & 0o077 == 0,
        markerStat.st_size > 0,
        markerStat.st_size <= maximumPendingMarkerBytes
      else {
        throw RetirementError.unsafeOrUnverifiableJournal
      }

      let handle = FileHandle(fileDescriptor: markerFD, closeOnDealloc: false)
      guard let data = try? handle.readToEnd(),
        data.count == Int(markerStat.st_size),
        let pending = try? JSONDecoder().decode(PendingJournalRetirement.self, from: data),
        isValidPendingManifest(pending)
      else {
        throw RetirementError.unsafeOrUnverifiableJournal
      }

      // `retired-execution-journals/`, the archive directory, and
      // `execution-journals/` were synced before writing the pending marker, so
      // any absence or permission/type anomaly fails closed retaining the marker.
      let retiredFD = openat(
        workFD,
        "retired-execution-journals",
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard retiredFD >= 0 else {
        throw RetirementError.unsafeOrUnverifiableJournal
      }
      defer { Darwin.close(retiredFD) }
      var retiredStat = stat()
      guard fstat(retiredFD, &retiredStat) == 0,
        (retiredStat.st_mode & S_IFMT) == S_IFDIR,
        retiredStat.st_uid == expectedOwner,
        retiredStat.st_mode & 0o077 == 0
      else {
        throw RetirementError.unsafeOrUnverifiableJournal
      }

      let archiveFD = openat(
        retiredFD,
        pending.archiveDirectoryName,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard archiveFD >= 0 else {
        throw RetirementError.unsafeOrUnverifiableJournal
      }
      defer { Darwin.close(archiveFD) }
      var archiveStat = stat()
      guard fstat(archiveFD, &archiveStat) == 0,
        (archiveStat.st_mode & S_IFMT) == S_IFDIR,
        archiveStat.st_uid == expectedOwner,
        archiveStat.st_mode & 0o077 == 0
      else {
        throw RetirementError.unsafeOrUnverifiableJournal
      }

      let journalsFD = openat(
        workFD,
        "execution-journals",
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard journalsFD >= 0 else {
        throw RetirementError.unsafeJournalDirectory
      }
      defer { Darwin.close(journalsFD) }
      var journalsStat = stat()
      guard fstat(journalsFD, &journalsStat) == 0,
        (journalsStat.st_mode & S_IFMT) == S_IFDIR,
        journalsStat.st_uid == expectedOwner,
        journalsStat.st_mode & 0o077 == 0
      else {
        throw RetirementError.unsafeJournalDirectory
      }

      var expectedArchivedFiles = Set<String>()
      var companionsToRestore = [String]()
      var retiredPrimaryCount = 0

      for entry in pending.entries {
        let primaryArchive = inspectPendingFile(
          named: entry.filename,
          in: archiveFD,
          expectedOwner: expectedOwner,
          expectedDigest: entry.primaryDigest,
          expectedSize: nil
        )
        let primaryActive = inspectPendingFile(
          named: entry.filename,
          in: journalsFD,
          expectedOwner: expectedOwner,
          expectedDigest: entry.primaryDigest,
          expectedSize: nil
        )

        let primaryIsArchived: Bool
        switch (primaryArchive, primaryActive) {
        case (.validMatch, .absent):
          primaryIsArchived = true
          retiredPrimaryCount += 1
          expectedArchivedFiles.insert(entry.filename)
        case (.absent, .validMatch):
          primaryIsArchived = false
        default:
          // Missing from both, duplicated in both, altered, symlinked, or wrong mode/owner.
          throw RetirementError.unsafeOrUnverifiableJournal
        }

        if entry.hasPerformanceCompanion,
          let perfDigest = entry.performanceDigest,
          let perfSize = entry.performanceSize
        {
          let perfName = entry.filename + performanceCompanionSuffix
          let perfArchive = inspectPendingFile(
            named: perfName,
            in: archiveFD,
            expectedOwner: expectedOwner,
            expectedDigest: perfDigest,
            expectedSize: perfSize
          )
          let perfActive = inspectPendingFile(
            named: perfName,
            in: journalsFD,
            expectedOwner: expectedOwner,
            expectedDigest: perfDigest,
            expectedSize: perfSize
          )
          if primaryIsArchived {
            // Companion always moves before its primary: it must be intact in archiveFD.
            guard case (.validMatch, .absent) = (perfArchive, perfActive) else {
              throw RetirementError.unsafeOrUnverifiableJournal
            }
            expectedArchivedFiles.insert(perfName)
          } else {
            switch (perfArchive, perfActive) {
            case (.absent, .validMatch):
              break
            case (.validMatch, .absent):
              // Crash occurred after moving companion and before moving primary:
              // restore companion back into execution-journals/ so they retire together.
              expectedArchivedFiles.insert(perfName)
              companionsToRestore.append(perfName)
            default:
              throw RetirementError.unsafeOrUnverifiableJournal
            }
          }
        }
      }

      guard let actualArchiveFiles = listDirectoryNames(in: archiveFD),
        actualArchiveFiles == expectedArchivedFiles
      else {
        throw RetirementError.unsafeOrUnverifiableJournal
      }

      for perfName in companionsToRestore {
        guard renameat(archiveFD, perfName, journalsFD, perfName) == 0 else {
          throw RetirementError.renameFailed(errno)
        }
      }

      // Sync every modified directory and durably unlink the pending marker
      // BEFORE pruning an empty archive directory so a second crash or sync
      // failure before marker unlink never leaves the marker pointing at ENOENT.
      try synchronize(archiveFD, pending.archiveDirectoryName)
      try synchronize(retiredFD, "retired-execution-journals")
      try synchronize(journalsFD, "execution-journals")
      try synchronize(workFD, workingDirectory.lastPathComponent)

      if unlinkat(workFD, pendingRetirementFileName, 0) != 0 && errno != ENOENT {
        throw RetirementError.syncFailed(errno)
      }
      try synchronize(workFD, workingDirectory.lastPathComponent)

      if retiredPrimaryCount == 0 {
        if unlinkat(retiredFD, pending.archiveDirectoryName, AT_REMOVEDIR) == 0 {
          try? synchronize(retiredFD, "retired-execution-journals:prune")
        }
      }
      return retiredPrimaryCount > 0
    }

    private static func writePendingRetirementMarker(
      _ pending: PendingJournalRetirement,
      in workFD: Int32,
      workingDirectoryName: String,
      synchronize: (Int32, String) throws -> Void
    ) throws {
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.sortedKeys]
      guard let data = try? encoder.encode(pending) else {
        throw RetirementError.archiveCreationFailed
      }
      let tempName = ".\(pendingRetirementFileName).\(getpid()).\(UUID().uuidString).tmp"
      let fd = openat(
        workFD,
        tempName,
        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
        S_IRUSR | S_IWUSR
      )
      guard fd >= 0 else {
        throw RetirementError.archiveCreationFailed
      }
      var fdOpen = true
      var tempLinked = true
      defer {
        if fdOpen { _ = Darwin.close(fd) }
        if tempLinked { _ = unlinkat(workFD, tempName, 0) }
      }
      guard fchmod(fd, S_IRUSR | S_IWUSR) == 0 else {
        throw RetirementError.archiveCreationFailed
      }
      try data.withUnsafeBytes { raw in
        guard let base = raw.baseAddress else { return }
        var written = 0
        while written < raw.count {
          let count = Darwin.write(fd, base.advanced(by: written), raw.count - written)
          if count < 0 {
            if errno == EINTR { continue }
            throw RetirementError.archiveCreationFailed
          }
          if count == 0 {
            throw RetirementError.archiveCreationFailed
          }
          written += count
        }
      }
      guard fsync(fd) == 0 else {
        throw RetirementError.syncFailed(errno)
      }
      fdOpen = false
      guard Darwin.close(fd) == 0 else {
        throw RetirementError.syncFailed(errno)
      }
      guard renameat(workFD, tempName, workFD, pendingRetirementFileName) == 0 else {
        throw RetirementError.renameFailed(errno)
      }
      tempLinked = false
      try synchronize(workFD, workingDirectoryName)
    }

    private static func verifyExactPrimaryJournalBytes(
      filename: String,
      expectedIdentity: JournalIdentity,
      expectedTranscript: Data,
      in journalsFD: Int32,
      expectedOwner: uid_t
    ) throws {
      let fileFD = openat(journalsFD, filename, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
      guard fileFD >= 0 else {
        throw RetirementError.journalChangedBeforeRename
      }
      defer { Darwin.close(fileFD) }
      var currentStat = stat()
      guard fstat(fileFD, &currentStat) == 0,
        (currentStat.st_mode & S_IFMT) == S_IFREG,
        currentStat.st_uid == expectedOwner,
        currentStat.st_mode & 0o077 == 0,
        currentStat.st_dev == expectedIdentity.dev,
        currentStat.st_ino == expectedIdentity.ino,
        currentStat.st_size == expectedIdentity.size
      else {
        throw RetirementError.journalChangedBeforeRename
      }
      let handle = FileHandle(fileDescriptor: fileFD, closeOnDealloc: false)
      guard let currentData = try? handle.readToEnd(),
        currentData == expectedTranscript
      else {
        throw RetirementError.journalChangedBeforeRename
      }
    }

    private static func verifySnapshotForOverride(
      expectedSnapshot: [DirectoryEntryRead],
      candidates: [CandidateRead],
      in journalsDir: URL,
      expectedOwner: uid_t
    ) throws -> [URL] {
      guard
        case .scanned(let entries) = scanJournalDirectory(
          in: journalsDir,
          expectedOwner: expectedOwner
        ),
        entries == expectedSnapshot
      else {
        throw RetirementError.journalChangedBeforeRename
      }
      var files = [URL]()
      for expected in candidates {
        if expected.hasPerformanceCompanion {
          files.append(
            journalsDir.appendingPathComponent(expected.filename + performanceCompanionSuffix)
          )
        }
        files.append(journalsDir.appendingPathComponent(expected.filename))
      }
      return files
    }

    /// Retires optional `.performance.jsonl` timing companions first, then
    /// commits retirement via POSIX `renameat` on each primary `.jsonl` journal
    /// bound to the complete Phase 1 directory snapshot and exact byte-level
    /// pre-rename verification, with durable pending-retirement intent so any
    /// mid-loop or `fsync` interruption is durably finalized on retry.
    private static func verifyExactPerformanceCompanion(
      filename: String,
      expectedIdentity: JournalIdentity,
      expectedDigest: String,
      in journalsFD: Int32,
      expectedOwner: uid_t
    ) throws {
      let fileFD = openat(journalsFD, filename, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
      guard fileFD >= 0 else {
        throw RetirementError.journalChangedBeforeRename
      }
      defer { Darwin.close(fileFD) }
      var currentStat = stat()
      guard fstat(fileFD, &currentStat) == 0,
        (currentStat.st_mode & S_IFMT) == S_IFREG,
        currentStat.st_uid == expectedOwner,
        currentStat.st_mode & 0o077 == 0,
        currentStat.st_size >= 0,
        currentStat.st_size <= maximumTranscriptBytes
      else {
        throw RetirementError.unsafePerformanceCompanion
      }
      guard currentStat.st_dev == expectedIdentity.dev,
        currentStat.st_ino == expectedIdentity.ino,
        currentStat.st_size == expectedIdentity.size
      else {
        throw RetirementError.journalChangedBeforeRename
      }
      let currentData: Data
      if currentStat.st_size == 0 {
        currentData = Data()
      } else {
        let handle = FileHandle(fileDescriptor: fileFD, closeOnDealloc: false)
        guard let bytes = try? handle.readToEnd(),
          bytes.count == Int(currentStat.st_size)
        else {
          throw RetirementError.journalChangedBeforeRename
        }
        currentData = bytes
      }
      guard SHA256Digest(hashing: currentData).rawValue == expectedDigest else {
        throw RetirementError.journalChangedBeforeRename
      }
    }

    private static func retireJournalsAtomically(
      expectedSnapshot: [DirectoryEntryRead],
      candidates: [CandidateRead],
      workingDirectory: URL,
      removalName: String,
      expectedOwner: uid_t,
      synchronize: (Int32, String) throws -> Void,
      beforeFirstMove: (() throws -> Void)? = nil,
      afterCompanionMove: ((Int, String) throws -> Void)? = nil,
      afterMoveIndex: ((Int, String) throws -> Void)? = nil
    ) throws {
      let workFD = Darwin.open(
        workingDirectory.path,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard workFD >= 0 else { throw RetirementError.unsafeWorkingDirectory }
      defer { Darwin.close(workFD) }

      var workStat = stat()
      guard fstat(workFD, &workStat) == 0,
        (workStat.st_mode & S_IFMT) == S_IFDIR,
        workStat.st_uid == expectedOwner,
        workStat.st_mode & 0o077 == 0
      else {
        throw RetirementError.unsafeWorkingDirectory
      }

      let journalsFD = openat(
        workFD,
        "execution-journals",
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard journalsFD >= 0 else { throw RetirementError.unsafeJournalDirectory }
      defer { Darwin.close(journalsFD) }

      // Bind retirement to the COMPLETE initial classified directory snapshot:
      // any added/removed sibling, mutated preserved journal, or newly unsafe
      // entry aborts before creating an archive or moving any file.
      guard
        case .scanned(let entries) = scanOpenJournalDirectory(
          dirFD: journalsFD,
          expectedOwner: expectedOwner
        ),
        entries == expectedSnapshot
      else {
        throw RetirementError.journalChangedBeforeRename
      }

      // Open or create `retired-execution-journals/` safely relative to workFD.
      if mkdirat(workFD, "retired-execution-journals", S_IRWXU) != 0 && errno != EEXIST {
        throw RetirementError.archiveCreationFailed
      }
      let retiredFD = openat(
        workFD,
        "retired-execution-journals",
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard retiredFD >= 0 else { throw RetirementError.archiveCreationFailed }
      defer { Darwin.close(retiredFD) }

      var retiredStat = stat()
      guard fstat(retiredFD, &retiredStat) == 0,
        (retiredStat.st_mode & S_IFMT) == S_IFDIR,
        retiredStat.st_uid == expectedOwner,
        retiredStat.st_mode & 0o077 == 0
      else {
        throw RetirementError.archiveCreationFailed
      }

      // Create a fresh unique destination directory under retiredFD and sync
      // parent directories before recording the pending-retirement manifest.
      var destName = removalName
      var attempt = 1
      while mkdirat(retiredFD, destName, S_IRWXU) != 0 {
        guard errno == EEXIST, attempt < 100 else {
          throw RetirementError.archiveCreationFailed
        }
        attempt += 1
        destName = "\(removalName)-\(attempt)"
      }

      let destFD = openat(
        retiredFD,
        destName,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      )
      guard destFD >= 0 else { throw RetirementError.archiveCreationFailed }
      defer { Darwin.close(destFD) }

      let workDirName = workingDirectory.lastPathComponent
      try synchronize(destFD, "\(destName):prepare")
      try synchronize(retiredFD, "retired-execution-journals:prepare")
      try synchronize(workFD, "\(workDirName):prepare")

      // Durably record complete pending-retirement manifest BEFORE the first
      // renameat so any partial multi-journal move, companion-only crash, or
      // trailing fsync failure is verified and finalized cleanly on retry.
      let manifestEntries = try candidates.map { item -> PendingRetiredEntry in
        if item.hasPerformanceCompanion {
          guard let perfIdentity = item.performanceIdentity,
            let perfDigest = item.performanceDigest
          else {
            throw RetirementError.unsafePerformanceCompanion
          }
          return PendingRetiredEntry(
            filename: item.filename,
            primaryDigest: SHA256Digest(hashing: item.transcript).rawValue,
            hasPerformanceCompanion: true,
            performanceSize: Int64(perfIdentity.size),
            performanceDigest: perfDigest
          )
        }
        return PendingRetiredEntry(
          filename: item.filename,
          primaryDigest: SHA256Digest(hashing: item.transcript).rawValue,
          hasPerformanceCompanion: false,
          performanceSize: nil,
          performanceDigest: nil
        )
      }
      let pending = PendingJournalRetirement(
        format: 1,
        archiveDirectoryName: destName,
        entries: manifestEntries
      )
      try writePendingRetirementMarker(
        pending,
        in: workFD,
        workingDirectoryName: workDirName,
        synchronize: synchronize
      )

      var movedAnyFile = false
      defer {
        if !movedAnyFile {
          let unlinked = unlinkat(workFD, pendingRetirementFileName, 0) == 0 || errno == ENOENT
          if unlinked && fsync(workFD) == 0 {
            if unlinkat(retiredFD, destName, AT_REMOVEDIR) == 0 {
              _ = fsync(retiredFD)
            }
          }
        }
      }

      if let beforeFirstMove {
        try beforeFirstMove()
      }

      // Close the TOCTOU window across archive creation and pending-marker
      // durability by re-verifying the COMPLETE directory snapshot right before
      // moving the first file, and across subsequent multi-journal moves.
      var remainingExpectedEntries = expectedSnapshot
      for (index, item) in candidates.enumerated() {
        guard
          case .scanned(let currentEntries) = scanOpenJournalDirectory(
            dirFD: journalsFD,
            expectedOwner: expectedOwner
          ),
          currentEntries == remainingExpectedEntries
        else {
          throw RetirementError.journalChangedBeforeRename
        }

        let filename = item.filename
        let perfFilename = filename + performanceCompanionSuffix

        // Final exact byte + identity check on the primary journal right before
        // moving its companion and primary file (catches same-size overwrites).
        try verifyExactPrimaryJournalBytes(
          filename: filename,
          expectedIdentity: item.identity,
          expectedTranscript: item.transcript,
          in: journalsFD,
          expectedOwner: expectedOwner
        )

        // Move optional diagnostic performance log first (bound to captured
        // identity and SHA-256 digest) so any failure before the primary
        // journal rename leaves the primary journal active.
        if item.hasPerformanceCompanion {
          guard let perfIdentity = item.performanceIdentity,
            let perfDigest = item.performanceDigest
          else {
            throw RetirementError.unsafePerformanceCompanion
          }
          try verifyExactPerformanceCompanion(
            filename: perfFilename,
            expectedIdentity: perfIdentity,
            expectedDigest: perfDigest,
            in: journalsFD,
            expectedOwner: expectedOwner
          )
          guard renameat(journalsFD, perfFilename, destFD, perfFilename) == 0 else {
            throw RetirementError.renameFailed(errno)
          }
          movedAnyFile = true
          if let afterCompanionMove {
            try afterCompanionMove(index, filename)
          }
        }

        // Re-verify exact bytes right before committing primary renameat.
        try verifyExactPrimaryJournalBytes(
          filename: filename,
          expectedIdentity: item.identity,
          expectedTranscript: item.transcript,
          in: journalsFD,
          expectedOwner: expectedOwner
        )

        guard renameat(journalsFD, filename, destFD, filename) == 0 else {
          throw RetirementError.renameFailed(errno)
        }
        movedAnyFile = true
        remainingExpectedEntries.removeAll { $0.filename == filename }

        if let afterMoveIndex {
          try afterMoveIndex(index, filename)
        }

        try synchronize(destFD, destName)
        try synchronize(journalsFD, "execution-journals")
      }

      try synchronize(retiredFD, "retired-execution-journals")
      try synchronize(workFD, workDirName)

      if unlinkat(workFD, pendingRetirementFileName, 0) != 0 && errno != ENOENT {
        throw RetirementError.syncFailed(errno)
      }
      try synchronize(workFD, workDirName)
    }
  }
#endif
