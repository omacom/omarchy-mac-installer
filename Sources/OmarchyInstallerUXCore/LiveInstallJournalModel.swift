#if os(macOS)
  import Foundation
  import OmarchyAppleInstallerTrustCore

  /// Consumes the advisory journal stream the helper forwards while the engine
  /// runs, and turns it into display state.
  ///
  /// Two rules keep this display-only:
  /// 1. Every newly appended line is incrementally validated with
  ///    `EngineTranscriptStreamDecoder`, sharing the exact contract rules of
  ///    the authoritative `validateEngineTranscript(_:)` post-run path without
  ///    re-decoding earlier lines on every chunk.
  /// 2. A validation failure sets `degraded` and freezes the last good state.
  ///    It never throws, never fails the install, and never cancels anything —
  ///    the authoritative outcome still arrives on the XPC reply path.
  public struct LiveInstallJournalModel: Sendable {
    public static let stagePhases = [
      "apfs_preparation", "stub_and_esp", "awaiting_recovery",
    ]

    private static let phaseOrder = [
      "preflight": 0,
      "existing_removal": 1,
      "apfs_preparation": 2,
      "stub_and_esp": 3,
      "awaiting_recovery": 4,
      "boot_policy": 5,
      "media_handoff": 6,
      "omarchy_install": 7,
    ]

    public private(set) var raw = Data()
    public private(set) var degraded = false
    public private(set) var checkpoints = [ValidatedEngineCheckpoint]()
    public private(set) var completion: EngineCompletionOutcome?
    public private(set) var lastEventName: String?
    public private(set) var planCandidateKind: String?
    public private(set) var shrinkStartedAt: Date?
    public private(set) var totalShrinkSeconds: TimeInterval = 0
    public private(set) var feed = [JournalFeedLine]()
    /// Total number of transcript lines decoded by the incremental validator
    /// since initialization or the most recent reset/sequence-1 replay.
    public private(set) var decodedLineCount: Int = 0

    private var parser = LiveInstallJournalParser()
    private var planDigest: String?
    private var shrinkStartedMonotonic: TimeInterval?

    public init() {}

    public var currentPhase: String? {
      if let highest = checkpoints.max(by: { left, right in
        (Self.phaseOrder[left.phase] ?? -1) < (Self.phaseOrder[right.phase] ?? -1)
      }) {
        return highest.phase
      }
      return nil
    }

    public mutating func consume(
      _ chunk: Data,
      at now: Date = Date(),
      monotonicNow: TimeInterval? = nil
    ) {
      let monotonic = monotonicNow ?? now.timeIntervalSinceReferenceDate
      let update = parser.parse(chunk, at: now, monotonicNow: monotonic)
      apply(update)
    }

    /// Applies an incrementally parsed delta produced by `LiveInstallJournalStream`
    /// without re-decoding or copying the full transcript.
    public mutating func apply(_ update: LiveInstallJournalUpdate) {
      if update.replacesRaw {
        raw = update.rawChunk
      } else if !update.rawChunk.isEmpty {
        raw.append(update.rawChunk)
      }
      decodedLineCount = update.decodedLineCount

      switch update.outcome {
      case .empty:
        break
      case .appended(let records):
        degraded = false
        apply(records, at: update.timestamp, monotonicNow: update.monotonicTimestamp)
      case .reset(let records):
        let preserveShrinkTiming = Self.shouldPreserveShrinkTiming(
          previousPlanDigest: planDigest,
          replayedRecords: records
        )
        degraded = false
        checkpoints = []
        completion = nil
        lastEventName = nil
        planCandidateKind = nil
        planDigest = nil
        feed = []
        if !preserveShrinkTiming {
          shrinkStartedAt = nil
          shrinkStartedMonotonic = nil
          totalShrinkSeconds = 0
        }
        apply(records, at: update.timestamp, monotonicNow: update.monotonicTimestamp)
      case .degraded:
        degraded = true
      }
    }

    public mutating func reset() {
      raw = Data()
      degraded = false
      checkpoints = []
      completion = nil
      lastEventName = nil
      planCandidateKind = nil
      planDigest = nil
      shrinkStartedAt = nil
      shrinkStartedMonotonic = nil
      totalShrinkSeconds = 0
      feed = []
      decodedLineCount = 0
      parser.reset()
    }

    /// True while a resize plan is actively shrinking macOS (`apfs_preparation_started`
    /// emitted, `apfs-target-prepared` not yet reached, and no completion).
    public var isShrinkingMacOS: Bool {
      planCandidateKind == "resize"
        && lastEventName == "apfs_preparation_started"
        && !checkpoints.contains(where: { $0.identifier == "apfs-target-prepared" })
        && completion == nil
    }

    /// True when the advisory journal stream cleanly decoded at least the
    /// initial plan prefix (inspection, inventory, plan) without degradation
    /// and has not recorded any disk checkpoint or completion yet.
    ///
    /// Empty, truncated, degraded, or post-checkpoint streams all evaluate to
    /// `false` so failure guidance fails closed to removal instructions.
    public var isPreCheckpointVerified: Bool {
      decodedLineCount >= 3
        && checkpoints.isEmpty
        && completion == nil
        && !degraded
    }

    public var stageFractions: [Double] {
      Self.stagePhases.map { phase in
        checkpoints.contains { $0.phase == phase } ? 1 : 0
      }
    }

    /// The most recent thing the engine actually reported: the phase of the
    /// last started event when it is at or beyond the last checkpoint,
    /// otherwise the last completed checkpoint's phase.
    public var phaseTitle: String {
      let eventPhase = Self.phase(forEvent: lastEventName)
      let checkpointPhase = currentPhase
      let eventOrder = eventPhase.flatMap { Self.phaseOrder[$0] } ?? -1
      let checkpointOrder = checkpointPhase.flatMap { Self.phaseOrder[$0] } ?? -1

      if completion != nil {
        return PlainLanguage.installPhaseTitle(
          forPhase: checkpointPhase ?? eventPhase
        )
      }
      if let eventPhase, eventOrder >= checkpointOrder {
        return PlainLanguage.installPhaseTitle(forPhase: eventPhase)
      }
      if let checkpointPhase {
        return PlainLanguage.installPhaseTitle(forPhase: checkpointPhase)
      }
      return PlainLanguage.installPhaseTitle(forPhase: "preflight")
    }

    public func display(startedAt: Date) -> InstallProgressDisplay {
      InstallProgressDisplay(
        phaseTitle: phaseTitle,
        stageFractions: stageFractions,
        feed: feed,
        degraded: degraded,
        startedAt: startedAt,
        isShrinkingMacOS: isShrinkingMacOS,
        shrinkStartedAt: shrinkStartedAt
      )
    }

    private mutating func apply(
      _ records: [ValidatedEngineJournalRecord],
      at now: Date,
      monotonicNow: TimeInterval
    ) {
      for entry in records {
        let lineIndex = Int(entry.sequence - 1)
        switch entry.record {
        case .inspection, .inventory:
          break
        case .plan(let plan):
          planCandidateKind = plan.candidateKind
          planDigest = plan.planDigest
        case .event(_, let name):
          lastEventName = name
          feed.append(
            JournalFeedLine(
              id: lineIndex,
              kind: .event,
              text: PlainLanguage.eventSummary(name)
            )
          )
        case .checkpoint(let checkpoint):
          checkpoints.append(checkpoint)
          let evidence = " · verification \(PlainLanguage.shortDigest(checkpoint.evidenceDigest))"
          feed.append(
            JournalFeedLine(
              id: lineIndex,
              kind: .checkpoint,
              text: PlainLanguage.checkpointSummary(checkpoint.identifier) + " ✓" + evidence
            )
          )
        case .completion(let outcome):
          completion = outcome
          feed.append(
            JournalFeedLine(
              id: lineIndex,
              kind: .completion,
              text: "Result: "
                + outcome.rawValue.replacingOccurrences(
                  of: "_",
                  with: " "
                )
            )
          )
        }
      }

      if isShrinkingMacOS {
        if shrinkStartedAt == nil {
          shrinkStartedAt = now
          shrinkStartedMonotonic = monotonicNow
        }
      } else if let startedMonotonic = shrinkStartedMonotonic {
        totalShrinkSeconds += max(0, monotonicNow - startedMonotonic)
        shrinkStartedAt = nil
        shrinkStartedMonotonic = nil
      }
    }

    private static func phase(forEvent event: String?) -> String? {
      switch event {
      case "existing_removal_started": "existing_removal"
      case "apfs_preparation_started": "apfs_preparation"
      case "stub_and_esp_started": "stub_and_esp"
      case "recovery_handoff_started": "awaiting_recovery"
      default: nil
      }
    }

    /// Preserves in-progress or accumulated shrink timing across a sequence-1
    /// reattach replay of the same plan while still clearing shrink timing on
    /// a genuine 4->3 uncommitted rollback or a different plan.
    static func shouldPreserveShrinkTiming(
      previousPlanDigest: String?,
      replayedRecords: [ValidatedEngineJournalRecord]
    ) -> Bool {
      guard let previousPlanDigest else { return false }
      var replayedPlanDigest: String?
      var hasAPFSPreparationStarted = false
      for entry in replayedRecords {
        switch entry.record {
        case .plan(let plan):
          replayedPlanDigest = plan.planDigest
        case .event(_, let name):
          if name == "apfs_preparation_started" {
            hasAPFSPreparationStarted = true
          }
        case .inspection, .inventory, .checkpoint, .completion:
          break
        }
      }
      return replayedPlanDigest == previousPlanDigest && hasAPFSPreparationStarted
    }

    /// Newline-delimited records without their terminators. Empty lines are
    /// skipped; a trailing record with no newline is still returned.
    public static func lines(in data: Data) -> [Data] {
      var result = [Data]()
      var start = data.startIndex
      while let newline = data[start...].firstIndex(of: 0x0A) {
        if newline > start {
          result.append(Data(data[start..<newline]))
        }
        start = data.index(after: newline)
      }
      if start < data.endIndex {
        result.append(Data(data[start...]))
      }
      return result
    }
  }

  /// Lightweight incremental live-journal delta produced once by
  /// `LiveInstallJournalStream` and applied in O(delta) time by
  /// `LiveInstallJournalModel.apply(_:)`, avoiding both duplicate JSON parsing
  /// and full-buffer copy-on-write copies.
  public struct LiveInstallJournalUpdate: Sendable {
    public enum Outcome: Sendable {
      case empty
      case appended([ValidatedEngineJournalRecord])
      case reset([ValidatedEngineJournalRecord])
      case degraded
    }

    public let rawChunk: Data
    public let replacesRaw: Bool
    public let outcome: Outcome
    public let timestamp: Date
    public let monotonicTimestamp: TimeInterval
    public let decodedLineCount: Int

    public init(
      rawChunk: Data,
      replacesRaw: Bool,
      outcome: Outcome,
      timestamp: Date,
      monotonicTimestamp: TimeInterval,
      decodedLineCount: Int
    ) {
      self.rawChunk = rawChunk
      self.replacesRaw = replacesRaw
      self.outcome = outcome
      self.timestamp = timestamp
      self.monotonicTimestamp = monotonicTimestamp
      self.decodedLineCount = decodedLineCount
    }
  }

  private struct LiveInstallJournalParser: Sendable {
    private var streamDecoder = EngineTranscriptStreamDecoder()
    private var pendingFragment = Data()
    private var pendingSequenceReset = false
    private var hasPermanentCorruption = false
    private var hasSeenBytes = false

    var decodedLineCount: Int {
      streamDecoder.decodedLineCount
    }

    mutating func reset() {
      streamDecoder.reset()
      pendingFragment = Data()
      pendingSequenceReset = false
      hasPermanentCorruption = false
      hasSeenBytes = false
    }

    mutating func parse(
      _ chunk: Data,
      at now: Date,
      monotonicNow: TimeInterval
    ) -> LiveInstallJournalUpdate {
      guard !chunk.isEmpty else {
        return LiveInstallJournalUpdate(
          rawChunk: chunk,
          replacesRaw: false,
          outcome: .empty,
          timestamp: now,
          monotonicTimestamp: monotonicNow,
          decodedLineCount: streamDecoder.decodedLineCount
        )
      }

      if hasSeenBytes, Self.beginsAtFirstSequence(chunk) {
        pendingFragment = Data()
        pendingSequenceReset = false
        hasPermanentCorruption = false
        return parseFreshTranscript(
          chunk,
          rawChunk: chunk,
          replacesRaw: true,
          at: now,
          monotonicNow: monotonicNow
        )
      }

      hasSeenBytes = true
      guard !hasPermanentCorruption else {
        return LiveInstallJournalUpdate(
          rawChunk: chunk,
          replacesRaw: false,
          outcome: .degraded,
          timestamp: now,
          monotonicTimestamp: monotonicNow,
          decodedLineCount: streamDecoder.decodedLineCount
        )
      }

      let combined: Data
      if pendingFragment.isEmpty {
        combined = chunk
      } else {
        var merged = pendingFragment
        merged.append(chunk)
        combined = merged
      }

      guard combined.last == 0x0A else {
        pendingFragment = combined
        return LiveInstallJournalUpdate(
          rawChunk: chunk,
          replacesRaw: false,
          outcome: .degraded,
          timestamp: now,
          monotonicTimestamp: monotonicNow,
          decodedLineCount: streamDecoder.decodedLineCount
        )
      }
      pendingFragment = Data()

      if pendingSequenceReset {
        pendingSequenceReset = false
        return parseFreshTranscript(
          combined,
          rawChunk: chunk,
          replacesRaw: false,
          at: now,
          monotonicNow: monotonicNow
        )
      }

      do {
        let records = try streamDecoder.append(combined)
        return LiveInstallJournalUpdate(
          rawChunk: chunk,
          replacesRaw: false,
          outcome: .appended(records),
          timestamp: now,
          monotonicTimestamp: monotonicNow,
          decodedLineCount: streamDecoder.decodedLineCount
        )
      } catch {
        hasPermanentCorruption = true
        return LiveInstallJournalUpdate(
          rawChunk: chunk,
          replacesRaw: false,
          outcome: .degraded,
          timestamp: now,
          monotonicTimestamp: monotonicNow,
          decodedLineCount: streamDecoder.decodedLineCount
        )
      }
    }

    private mutating func parseFreshTranscript(
      _ data: Data,
      rawChunk: Data,
      replacesRaw: Bool,
      at now: Date,
      monotonicNow: TimeInterval
    ) -> LiveInstallJournalUpdate {
      guard data.last == 0x0A else {
        pendingFragment = data
        pendingSequenceReset = true
        return LiveInstallJournalUpdate(
          rawChunk: rawChunk,
          replacesRaw: replacesRaw,
          outcome: .degraded,
          timestamp: now,
          monotonicTimestamp: monotonicNow,
          decodedLineCount: streamDecoder.decodedLineCount
        )
      }
      var freshDecoder = EngineTranscriptStreamDecoder()
      do {
        let records = try freshDecoder.append(data)
        streamDecoder = freshDecoder
        hasPermanentCorruption = false
        return LiveInstallJournalUpdate(
          rawChunk: rawChunk,
          replacesRaw: replacesRaw,
          outcome: .reset(records),
          timestamp: now,
          monotonicTimestamp: monotonicNow,
          decodedLineCount: streamDecoder.decodedLineCount
        )
      } catch {
        hasPermanentCorruption = true
        return LiveInstallJournalUpdate(
          rawChunk: rawChunk,
          replacesRaw: replacesRaw,
          outcome: .degraded,
          timestamp: now,
          monotonicTimestamp: monotonicNow,
          decodedLineCount: streamDecoder.decodedLineCount
        )
      }
    }

    private static func beginsAtFirstSequence(_ chunk: Data) -> Bool {
      guard let first = firstNonEmptyLine(in: chunk),
        let object = try? JSONSerialization.jsonObject(with: first) as? [String: Any],
        let number = object["sequence"] as? NSNumber,
        CFGetTypeID(number) != CFBooleanGetTypeID(),
        !CFNumberIsFloatType(number)
      else {
        return false
      }
      return number.int64Value == 1
    }

    private static func firstNonEmptyLine(in data: Data) -> Data? {
      var start = data.startIndex
      while start < data.endIndex {
        if let newline = data[start...].firstIndex(of: 0x0A) {
          if newline > start {
            return Data(data[start..<newline])
          }
          start = data.index(after: newline)
        } else {
          return Data(data[start...])
        }
      }
      return nil
    }
  }

  /// Thread-safe single-parser journal stream that decodes incoming chunks once
  /// incrementally and emits lightweight deltas for UI consumers while tracking
  /// monotonic APFS shrink duration without retaining full transcript buffers.
  public final class LiveInstallJournalStream: @unchecked Sendable {
    private let lock = NSLock()
    private var parser = LiveInstallJournalParser()
    private var planCandidateKind: String?
    private var planDigest: String?
    private var lastEventName: String?
    private var hasPreparedAPFSTarget = false
    private var hasCompletion = false
    private var shrinkStartedMonotonic: TimeInterval?
    private var accumulatedShrinkSeconds: TimeInterval = 0

    public init() {}

    @discardableResult
    public func consume(
      _ chunk: Data,
      at now: Date = Date(),
      monotonicNow: TimeInterval = ProcessInfo.processInfo.systemUptime
    ) -> LiveInstallJournalUpdate {
      lock.withLock {
        let update = parser.parse(chunk, at: now, monotonicNow: monotonicNow)
        switch update.outcome {
        case .empty, .degraded:
          break
        case .appended(let records):
          trackShrink(for: records, monotonicNow: monotonicNow)
        case .reset(let records):
          let preserveShrinkTiming = LiveInstallJournalModel.shouldPreserveShrinkTiming(
            previousPlanDigest: planDigest,
            replayedRecords: records
          )
          planCandidateKind = nil
          planDigest = nil
          lastEventName = nil
          hasPreparedAPFSTarget = false
          hasCompletion = false
          if !preserveShrinkTiming {
            shrinkStartedMonotonic = nil
            accumulatedShrinkSeconds = 0
          }
          trackShrink(for: records, monotonicNow: monotonicNow)
        }
        return update
      }
    }

    public var totalShrinkSeconds: TimeInterval {
      lock.withLock { accumulatedShrinkSeconds }
    }

    public var decodedLineCount: Int {
      lock.withLock { parser.decodedLineCount }
    }

    private func trackShrink(
      for records: [ValidatedEngineJournalRecord],
      monotonicNow: TimeInterval
    ) {
      for entry in records {
        switch entry.record {
        case .inspection, .inventory:
          break
        case .plan(let plan):
          planCandidateKind = plan.candidateKind
          planDigest = plan.planDigest
        case .event(_, let name):
          lastEventName = name
        case .checkpoint(let checkpoint):
          if checkpoint.identifier == "apfs-target-prepared" {
            hasPreparedAPFSTarget = true
          }
        case .completion:
          hasCompletion = true
        }
      }

      let isShrinking =
        planCandidateKind == "resize"
        && lastEventName == "apfs_preparation_started"
        && !hasPreparedAPFSTarget
        && !hasCompletion
      if isShrinking {
        if shrinkStartedMonotonic == nil {
          shrinkStartedMonotonic = monotonicNow
        }
      } else if let startedMonotonic = shrinkStartedMonotonic {
        accumulatedShrinkSeconds += max(0, monotonicNow - startedMonotonic)
        shrinkStartedMonotonic = nil
      }
    }
  }
#endif
