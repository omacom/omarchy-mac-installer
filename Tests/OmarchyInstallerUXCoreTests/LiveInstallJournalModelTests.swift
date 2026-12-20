#if os(macOS)
  import CryptoKit
  import Foundation
  import OmarchyAppleInstallerTrustCore
  import XCTest

  @testable import OmarchyInstallerUXCore

  final class LiveInstallJournalModelTests: XCTestCase {
    func testFixtureReplayProducesPhaseProgression() throws {
      let lines = try JournalFixture.lines()
      var model = LiveInstallJournalModel()
      var titles = [String]()

      for line in lines {
        model.consume(line)
        titles.append(model.phaseTitle)
      }

      XCTAssertFalse(model.degraded)
      XCTAssertEqual(
        model.checkpoints.map(\.identifier),
        [
          "apfs-target-prepared", "stub-and-esp-installed",
          "recovery-handoff-prepared",
        ]
      )
      XCTAssertEqual(model.completion, .awaitingRecovery)
      XCTAssertEqual(model.stageFractions, [1, 1, 1])
      XCTAssertTrue(titles.contains("Preparing disk space…"))
      XCTAssertTrue(titles.contains("Writing boot files…"))
      XCTAssertTrue(titles.contains("Preparing final setup…"))
      XCTAssertEqual(model.feed.count, 7)
      XCTAssertEqual(model.feed.last?.kind, .completion)
    }

    func testPartialReplayTracksTheStageInFlight() throws {
      let lines = try JournalFixture.lines()
      var model = LiveInstallJournalModel()

      // Through the first checkpoint and the second started event.
      for line in lines.prefix(6) {
        model.consume(line)
      }

      XCTAssertFalse(model.degraded)
      XCTAssertEqual(model.stageFractions, [1, 0, 0])
      XCTAssertEqual(model.phaseTitle, "Writing boot files…")
      XCTAssertNil(model.completion)
    }

    func testCorruptLineDegradesWithoutThrowing() throws {
      let lines = try JournalFixture.lines()
      var model = LiveInstallJournalModel()
      for line in lines.prefix(4) {
        model.consume(line)
      }
      let goodCheckpoints = model.checkpoints

      model.consume(Data("{\"not\":\"an envelope\"}\n".utf8))

      XCTAssertTrue(model.degraded)
      XCTAssertEqual(model.checkpoints, goodCheckpoints)
      XCTAssertNil(model.completion)
    }

    func testSequenceRestartReplacesTheBuffer() throws {
      let lines = try JournalFixture.lines()
      var model = LiveInstallJournalModel()
      for line in lines {
        model.consume(line)
      }
      XCTAssertEqual(model.checkpoints.count, 3)

      // A reattach replays from offset zero on a fresh connection.
      let replay = lines.prefix(5).reduce(into: Data()) { $0.append($1) }
      model.consume(replay)

      XCTAssertFalse(model.degraded)
      XCTAssertEqual(model.checkpoints.map(\.identifier), ["apfs-target-prepared"])
      XCTAssertNil(model.completion)
      XCTAssertEqual(model.raw, replay)
    }

    func testWholeFileChunkIsAcceptedInOneGo() throws {
      let whole = try JournalFixture.data()
      var model = LiveInstallJournalModel()

      model.consume(whole)

      XCTAssertFalse(model.degraded)
      XCTAssertEqual(model.completion, .awaitingRecovery)
      XCTAssertEqual(model.stageFractions, [1, 1, 1])
    }

    func testResetClearsEverything() throws {
      var model = LiveInstallJournalModel()
      model.consume(try JournalFixture.data())

      model.reset()

      XCTAssertTrue(model.raw.isEmpty)
      XCTAssertFalse(model.degraded)
      XCTAssertTrue(model.checkpoints.isEmpty)
      XCTAssertTrue(model.feed.isEmpty)
      XCTAssertNil(model.completion)
      XCTAssertFalse(model.isShrinkingMacOS)
    }

    func testPreEventStageCopyAndResizeShrinkingStateTrackJournalTransitions() throws {
      let lines = try JournalFixture.lines()
      var model = LiveInstallJournalModel()

      // Before any event arrives (inspection + inventory + plan), title reflects
      // disk preflight rather than account verification.
      let t0 = Date(timeIntervalSince1970: 1_800_000_000)
      for line in lines.prefix(3) {
        model.consume(line, at: t0)
      }
      XCTAssertEqual(model.phaseTitle, "Checking the disk…")
      XCTAssertFalse(model.isShrinkingMacOS)
      XCTAssertNil(model.shrinkStartedAt)

      // Once apfs_preparation_started arrives on a resize plan, isShrinkingMacOS becomes true
      // and shrinkStartedAt records the exact shrink onset (separate from install start).
      let shrinkStart = t0.addingTimeInterval(120)
      model.consume(lines[3], at: shrinkStart)
      XCTAssertTrue(model.isShrinkingMacOS)
      XCTAssertEqual(model.shrinkStartedAt, shrinkStart)
      let display = model.display(startedAt: t0)
      XCTAssertTrue(display.isShrinkingMacOS)
      XCTAssertEqual(display.shrinkStartedAt, shrinkStart)

      // Once apfs-target-prepared checkpoint arrives, isShrinkingMacOS turns false
      // and shrinkStartedAt clears.
      model.consume(lines[4], at: shrinkStart.addingTimeInterval(600))
      XCTAssertFalse(model.isShrinkingMacOS)
      XCTAssertNil(model.shrinkStartedAt)
    }

    func testResizeEscalationThresholdAndDiskActivitySummaries() {
      XCTAssertFalse(
        PlainLanguage.shouldShowResizeEscalation(
          elapsed: PlainLanguage.resizeEscalationThresholdSeconds - 1
        )
      )
      XCTAssertTrue(
        PlainLanguage.shouldShowResizeEscalation(
          elapsed: PlainLanguage.resizeEscalationThresholdSeconds
        )
      )
      XCTAssertEqual(
        PlainLanguage.diskActivitySummary(throughputBytesPerSecond: nil),
        "Disk activity: monitoring…"
      )
      XCTAssertEqual(
        PlainLanguage.diskActivitySummary(throughputBytesPerSecond: 12_500_000),
        "Disk activity: active (12.5 MB/s)"
      )
      XCTAssertEqual(
        PlainLanguage.diskActivitySummary(throughputBytesPerSecond: 250_000),
        "Disk activity: quiet (0.25 MB/s)"
      )
      XCTAssertTrue(PlainLanguage.resizeExtendedWaitGuidance.contains("Remove Omarchy"))
      XCTAssertFalse(PlainLanguage.resizeExtendedWaitGuidance.contains("one more restart"))
      XCTAssertFalse(PlainLanguage.resizeExtendedWaitGuidance.contains("Your macOS data is intact"))
    }

    func testFreeSpacePlanDoesNotEnterShrinkingMacOSState() throws {
      func lengthPrefixedHex(_ fields: [String]) -> String {
        let canonical = fields.map { "\($0.utf8.count):\($0)" }.joined(separator: "|")
        return SHA256.hash(data: Data(canonical.utf8))
          .map { String(format: "%02x", $0) }
          .joined()
      }
      let sha = "sha256:" + String(repeating: "b", count: 64)
      let layoutDigest =
        "sha256:"
        + lengthPrefixedHex([
          "disk0", "free", "disk0s3", "447750000000", "107374182400",
        ])
      let digest = lengthPrefixedHex([
        "apple,j314s", "disk0", layoutDigest, "free", "disk0s3", "447750000000", "107374182400",
        "v0.9.0-omarchy.6", sha, sha, sha, "enterOneTrueRecovery,authenticateMachineOwner",
      ])
      let transcript = """
        {"schema_version":1,"sequence":1,"type":"inspection","payload":{"device_identifier":"apple,j314s","support":"supported"}}
        {"schema_version":1,"sequence":2,"type":"inventory","payload":{"layout_digest":"\(layoutDigest)","system_store_identifier":"disk0","candidates":[{"kind":"free","source_identifier":"disk0s3","offset_bytes":447750000000,"length_bytes":107374182400,"minimum_install_bytes":67501226240,"minimum_container_bytes":0}]}}
        {"schema_version":1,"sequence":3,"type":"plan","payload":{"plan_digest":"\(digest)","device_identifier":"apple,j314s","store_identifier":"disk0","layout_digest":"\(layoutDigest)","candidate_kind":"free","source_identifier":"disk0s3","offset_bytes":447750000000,"length_bytes":107374182400,"engine_version":"v0.9.0-omarchy.6","engine_digest":"\(sha)","metadata_digest":"\(sha)","payload_digest":"\(sha)","required_human_steps":["enterOneTrueRecovery","authenticateMachineOwner"]}}
        {"schema_version":1,"sequence":4,"type":"event","payload":{"plan_digest":"\(digest)","name":"apfs_preparation_started"}}
        """ + "\n"
      _ = try AppleInstallerTrustCore().validateEngineTranscript(Data(transcript.utf8))
      var model = LiveInstallJournalModel()
      model.consume(Data(transcript.utf8))
      XCTAssertFalse(model.degraded)
      XCTAssertFalse(model.isShrinkingMacOS)
    }

    func testResizePlanAccumulatesCompletedShrinkDuration() throws {
      let lines = try JournalFixture.lines()
      let start = Date(timeIntervalSinceReferenceDate: 1_000)
      var model = LiveInstallJournalModel()
      for line in lines.prefix(4) {
        model.consume(line, at: start)
      }
      XCTAssertTrue(model.isShrinkingMacOS)
      XCTAssertEqual(model.totalShrinkSeconds, 0)

      // 30 minutes later, apfs-target-prepared finishes the shrink.
      let shrinkEnd = start.addingTimeInterval(1_800)
      for line in lines.dropFirst(4) {
        model.consume(line, at: shrinkEnd)
      }
      XCTAssertFalse(model.isShrinkingMacOS)
      XCTAssertEqual(model.totalShrinkSeconds, 1_800, accuracy: 0.001)

      model.reset()
      XCTAssertEqual(model.totalShrinkSeconds, 0)
    }

    func testIncrementalDecodingValidatesEachLineOnceInLinearTime() throws {
      let lines = try JournalFixture.lines()
      var model = LiveInstallJournalModel()

      for (index, line) in lines.enumerated() {
        model.consume(line)
        XCTAssertFalse(model.degraded)
        XCTAssertEqual(
          model.decodedLineCount,
          index + 1,
          "Appending line \(index + 1) must decode only the new line, not re-decode earlier lines"
        )
      }
      XCTAssertEqual(model.decodedLineCount, lines.count)
      XCTAssertEqual(model.completion, .awaitingRecovery)
    }

    func testAtomicFourToThreeLineRollbackResetsShrinkStateAndContinuesIncrementally() throws {
      let lines = try JournalFixture.lines()
      let t0 = Date(timeIntervalSinceReferenceDate: 1_000)
      var model = LiveInstallJournalModel()

      for line in lines.prefix(4) {
        model.consume(line, at: t0, monotonicNow: 100)
      }
      XCTAssertFalse(model.degraded)
      XCTAssertTrue(model.isShrinkingMacOS)
      XCTAssertEqual(model.shrinkStartedAt, t0)
      XCTAssertEqual(model.feed.count, 1)
      XCTAssertEqual(model.decodedLineCount, 4)

      // Atomic 4->3 rollback replay starts at sequence 1 with only the first 3 read-only records.
      let rollbackReplay = lines.prefix(3).reduce(into: Data()) { $0.append($1) }
      let tRollback = t0.addingTimeInterval(30)
      model.consume(rollbackReplay, at: tRollback, monotonicNow: 130)

      XCTAssertFalse(model.degraded)
      XCTAssertFalse(model.isShrinkingMacOS)
      XCTAssertNil(model.shrinkStartedAt)
      XCTAssertEqual(model.totalShrinkSeconds, 0)
      XCTAssertNil(model.lastEventName)
      XCTAssertTrue(model.feed.isEmpty)
      XCTAssertTrue(model.checkpoints.isEmpty)
      XCTAssertEqual(model.phaseTitle, "Checking the disk…")
      XCTAssertEqual(model.raw, rollbackReplay)
      XCTAssertEqual(model.decodedLineCount, 3)

      // Subsequent retry appends lines 4..10 incrementally without re-decoding lines 1..3.
      let retryStart = tRollback.addingTimeInterval(10)
      model.consume(lines[3], at: retryStart, monotonicNow: 140)
      XCTAssertTrue(model.isShrinkingMacOS)
      XCTAssertEqual(model.shrinkStartedAt, retryStart)
      XCTAssertEqual(model.decodedLineCount, 4)

      for line in lines.dropFirst(4) {
        model.consume(line, at: retryStart.addingTimeInterval(600), monotonicNow: 740)
      }
      XCTAssertFalse(model.degraded)
      XCTAssertFalse(model.isShrinkingMacOS)
      XCTAssertEqual(model.totalShrinkSeconds, 600, accuracy: 0.001)
      XCTAssertEqual(model.completion, .awaitingRecovery)
      XCTAssertEqual(model.decodedLineCount, lines.count)
    }

    func testExistingRemovalPhaseOrderingAndEventTitleAreTrackedCorrectly() throws {
      func lengthPrefixedHex(_ fields: [String]) -> String {
        let canonical = fields.map { "\($0.utf8.count):\($0)" }.joined(separator: "|")
        return SHA256.hash(data: Data(canonical.utf8))
          .map { String(format: "%02x", $0) }
          .joined()
      }
      let sha = "sha256:" + String(repeating: "c", count: 64)
      let identity = "sha256:" + String(repeating: "d", count: 64)
      let layoutDigest =
        "sha256:"
        + lengthPrefixedHex([
          "disk0", "replace", "disk0s4", "447750000000", "107374182400", identity,
        ])
      let planDigest = lengthPrefixedHex([
        "apple,j314s", "disk0", layoutDigest, "replace", "disk0s4", "447750000000", "107374182400",
        "v0.9.2-omarchy.20", sha, sha, sha, "enterOneTrueRecovery,authenticateMachineOwner",
      ])
      let replaceLines = [
        #"{"schema_version":1,"sequence":1,"type":"inspection","payload":{"device_identifier":"apple,j314s","support":"supported"}}"#,
        #"{"schema_version":1,"sequence":2,"type":"inventory","payload":{"layout_digest":"\#(layoutDigest)","system_store_identifier":"disk0","candidates":[{"kind":"replace","source_identifier":"disk0s4","offset_bytes":447750000000,"length_bytes":107374182400,"minimum_install_bytes":67501226240,"minimum_container_bytes":0,"identity_digest":"\#(identity)"}]}}"#,
        #"{"schema_version":1,"sequence":3,"type":"plan","payload":{"plan_digest":"\#(planDigest)","device_identifier":"apple,j314s","store_identifier":"disk0","layout_digest":"\#(layoutDigest)","candidate_kind":"replace","source_identifier":"disk0s4","offset_bytes":447750000000,"length_bytes":107374182400,"engine_version":"v0.9.2-omarchy.20","engine_digest":"\#(sha)","metadata_digest":"\#(sha)","payload_digest":"\#(sha)","required_human_steps":["enterOneTrueRecovery","authenticateMachineOwner"]}}"#,
        #"{"schema_version":1,"sequence":4,"type":"event","payload":{"plan_digest":"\#(planDigest)","name":"existing_removal_started"}}"#,
        #"{"schema_version":1,"sequence":5,"type":"checkpoint","payload":{"plan_digest":"\#(planDigest)","identifier":"existing-install-removed","phase":"existing_removal","evidence_digest":"\#(sha)"}}"#,
        #"{"schema_version":1,"sequence":6,"type":"event","payload":{"plan_digest":"\#(planDigest)","name":"apfs_preparation_started"}}"#,
        #"{"schema_version":1,"sequence":7,"type":"checkpoint","payload":{"plan_digest":"\#(planDigest)","identifier":"apfs-target-prepared","phase":"apfs_preparation","evidence_digest":"\#(sha)"}}"#,
      ].map { Data(($0 + "\n").utf8) }

      var model = LiveInstallJournalModel()
      for line in replaceLines.prefix(4) {
        model.consume(line)
      }
      XCTAssertFalse(model.degraded)
      XCTAssertEqual(model.phaseTitle, "Removing the previous Omarchy installation…")

      model.consume(replaceLines[4])
      XCTAssertFalse(model.degraded)
      XCTAssertEqual(model.currentPhase, "existing_removal")
      XCTAssertEqual(model.phaseTitle, "Removing the previous Omarchy installation…")

      model.consume(replaceLines[5])
      XCTAssertEqual(model.phaseTitle, "Preparing disk space…")

      model.consume(replaceLines[6])
      XCTAssertEqual(model.currentPhase, "apfs_preparation")
      XCTAssertEqual(model.decodedLineCount, 7)
    }

    func testSharedJournalStreamTracksMonotonicShrinkSeparatelyFromWallClockAndParsesOnce() throws {
      let lines = try JournalFixture.lines()
      let stream = LiveInstallJournalStream()
      var model = LiveInstallJournalModel()
      let wallStart = Date(timeIntervalSince1970: 1_800_000_000)

      for line in lines.prefix(4) {
        let update = stream.consume(line, at: wallStart, monotonicNow: 500)
        model.apply(update)
      }
      XCTAssertEqual(model.shrinkStartedAt, wallStart)
      XCTAssertTrue(model.isShrinkingMacOS)
      XCTAssertEqual(stream.decodedLineCount, 4)
      XCTAssertEqual(model.decodedLineCount, 4)

      // Wall clock jumps backward (e.g. NTP adjustment), while monotonic uptime advances 420s.
      let wallAdjusted = wallStart.addingTimeInterval(-3600)
      for line in lines.dropFirst(4) {
        let update = stream.consume(line, at: wallAdjusted, monotonicNow: 920)
        model.apply(update)
      }
      XCTAssertEqual(stream.totalShrinkSeconds, 420, accuracy: 0.001)
      XCTAssertEqual(model.totalShrinkSeconds, 420, accuracy: 0.001)
      XCTAssertEqual(stream.decodedLineCount, lines.count)
      XCTAssertEqual(model.decodedLineCount, lines.count)
      XCTAssertEqual(model.completion, .awaitingRecovery)
    }

    func testBooleanOrFloatSequenceOneDoesNotTriggerTranscriptReset() throws {
      let lines = try JournalFixture.lines()
      var model = LiveInstallJournalModel()
      for line in lines.prefix(5) {
        model.consume(line)
      }
      let goodRaw = model.raw
      let goodCheckpoints = model.checkpoints
      XCTAssertEqual(goodCheckpoints.count, 1)

      // Boolean `true` bridges to 1 in Foundation `as? Int`; it must be rejected
      // as corrupt without treating the chunk as a sequence-1 replay.
      let boolLine =
        #"{"schema_version":1,"sequence":true,"type":"inspection","payload":{"device_identifier":"apple,j314s","support":"supported"}}"#
      let boolChunk = Data((boolLine + "\n").utf8)
      model.consume(boolChunk)
      XCTAssertTrue(model.degraded)
      XCTAssertEqual(model.checkpoints, goodCheckpoints)
      XCTAssertEqual(model.raw, goodRaw + boolChunk)

      // Float `1.0` must also fail closed without replacing the transcript.
      var model2 = LiveInstallJournalModel()
      for line in lines.prefix(5) {
        model2.consume(line)
      }
      let floatLine =
        #"{"schema_version":1,"sequence":1.0,"type":"inspection","payload":{"device_identifier":"apple,j314s","support":"supported"}}"#
      let floatChunk = Data((floatLine + "\n").utf8)
      model2.consume(floatChunk)
      XCTAssertTrue(model2.degraded)
      XCTAssertEqual(model2.checkpoints, goodCheckpoints)
      XCTAssertEqual(model2.raw, goodRaw + floatChunk)
    }

    func testSplitSequenceOneReplayPreservesRawBytesWithoutDuplication() throws {
      let lines = try JournalFixture.lines()
      let stream = LiveInstallJournalStream()
      var model = LiveInstallJournalModel()

      for line in lines.prefix(4) {
        model.apply(stream.consume(line))
      }
      XCTAssertEqual(model.decodedLineCount, 4)

      let replay = lines.prefix(3).reduce(into: Data()) { $0.append($1) }
      let splitPoint = lines[0].count + 10
      let firstHalf = Data(replay.prefix(splitPoint))
      let secondHalf = Data(replay.dropFirst(splitPoint))

      model.apply(stream.consume(firstHalf))
      XCTAssertTrue(model.degraded)
      XCTAssertEqual(model.raw, firstHalf)

      model.apply(stream.consume(secondHalf))
      XCTAssertFalse(model.degraded)
      XCTAssertEqual(model.raw, replay)
      XCTAssertEqual(model.decodedLineCount, 3)
      XCTAssertEqual(stream.decodedLineCount, 3)
    }

    func testIdenticalSequenceOneReplayWhileShrinkingPreservesShrinkTiming() throws {
      let lines = try JournalFixture.lines()
      let stream = LiveInstallJournalStream()
      var model = LiveInstallJournalModel()
      let t0 = Date(timeIntervalSinceReferenceDate: 1_000)

      for line in lines.prefix(4) {
        model.apply(stream.consume(line, at: t0, monotonicNow: 100))
      }
      XCTAssertTrue(model.isShrinkingMacOS)
      XCTAssertEqual(model.shrinkStartedAt, t0)

      // Reattach replays lines 1..4 for the exact same resize plan 120s later while still shrinking.
      let reattachReplay = lines.prefix(4).reduce(into: Data()) { $0.append($1) }
      model.apply(
        stream.consume(reattachReplay, at: t0.addingTimeInterval(120), monotonicNow: 220)
      )
      XCTAssertFalse(model.degraded)
      XCTAssertTrue(model.isShrinkingMacOS)
      XCTAssertEqual(
        model.shrinkStartedAt, t0,
        "Identical sequence-1 replay while shrinking must preserve original shrinkStartedAt")

      // Shrink finishes at monotonic 700 (600s total since original onset at monotonic 100).
      for line in lines.dropFirst(4) {
        model.apply(stream.consume(line, at: t0.addingTimeInterval(600), monotonicNow: 700))
      }
      XCTAssertFalse(model.isShrinkingMacOS)
      XCTAssertEqual(model.totalShrinkSeconds, 600, accuracy: 0.001)
      XCTAssertEqual(stream.totalShrinkSeconds, 600, accuracy: 0.001)
    }

    func testCorruptSequenceOneReplayDegradesWhileFreezingLastGoodState() throws {
      let lines = try JournalFixture.lines()
      var model = LiveInstallJournalModel()
      for line in lines.prefix(5) {
        model.consume(line)
      }
      let goodCheckpoints = model.checkpoints
      XCTAssertEqual(goodCheckpoints.count, 1)

      model.consume(Data("{\"schema_version\":1,\"sequence\":1,\"type\":\"bogus\"}\n".utf8))
      XCTAssertTrue(model.degraded)
      XCTAssertEqual(model.checkpoints, goodCheckpoints)
    }
  }

  /// The recorded 2026-08-29 M1 fresh install, decoded by the real trust core.
  enum JournalFixture {
    static func url() -> URL {
      var root = URL(fileURLWithPath: #filePath)
      for _ in 0..<3 {
        root = root.deletingLastPathComponent()
      }
      return
        root
        .appendingPathComponent("evidence/apple-silicon")
        .appendingPathComponent("2026-08-29-m1-fresh-install-v6")
        .appendingPathComponent("execution-journal.jsonl")
    }

    static func data() throws -> Data {
      try Data(contentsOf: url())
    }

    static func lines() throws -> [Data] {
      let data = try data()
      var result = [Data]()
      var start = data.startIndex
      while let newline = data[start...].firstIndex(of: 0x0A) {
        result.append(Data(data[start...newline]))
        start = data.index(after: newline)
      }
      return result
    }
  }
#endif
