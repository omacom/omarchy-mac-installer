#if os(macOS)
  import CryptoKit
  import Darwin
  import Foundation
  import Security
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  final class TypedHelperProgressTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 1_788_000_000)

    func testTypedProgressEventAndErrorPayloadCodecValidation() throws {
      let digest = SHA256Digest(hashing: Data("binding".utf8)).rawValue
      let errorPayload = TypedHelperErrorPayload(
        category: .catalogAuthentication,
        code: "catalog_rollback",
        diskUnchanged: true,
        summary: "Catalog\u{1B}[31m rollback\nignored-second-line"
      )
      XCTAssertEqual(errorPayload.schemaVersion, 1)
      XCTAssertEqual(errorPayload.summary, "Catalog[31m rollback")

      let event = TypedHelperProgressEvent(
        eventSequence: 3,
        bindingDigest: digest,
        kind: .errorNotice,
        helperPhase: "authenticating_catalog",
        journalOffsetBytes: 128,
        error: errorPayload,
        advisory: true
      )
      let encoded = try TypedHelperProgressCodec.encode(event)
      let decoded = try TypedHelperProgressCodec.decodeEvent(encoded)
      XCTAssertEqual(decoded, event)

      // Reject unsupported schema version.
      let futureSchema = Data(
        """
        {"advisory":true,"event_sequence":1,"kind":"helper_phase","schema_version":2}
        """.utf8
      )
      XCTAssertThrowsError(try TypedHelperProgressCodec.decodeEvent(futureSchema)) { error in
        XCTAssertEqual(error as? TypedHelperProgressCodecError, .unsupportedSchema(2))
      }

      // Reject non-advisory event.
      let nonAdvisory = Data(
        """
        {"advisory":false,"event_sequence":1,"kind":"helper_phase","schema_version":1}
        """.utf8
      )
      XCTAssertThrowsError(try TypedHelperProgressCodec.decodeEvent(nonAdvisory)) { error in
        XCTAssertEqual(error as? TypedHelperProgressCodecError, .nonAdvisoryEvent)
      }

      // Reject non-newline-terminated journal chunk.
      let partialLineEvent = TypedHelperProgressEvent(
        eventSequence: 1,
        bindingDigest: digest,
        kind: .journalAppend,
        journalLines: Data("{\"sequence\":1}".utf8),
        advisory: true
      )
      XCTAssertThrowsError(try TypedHelperProgressCodec.encode(partialLineEvent)) { error in
        XCTAssertEqual(error as? TypedHelperProgressCodecError, .invalidField("journal_lines"))
      }

      // Reject malformed nested error payloads (unsupported nested schema or empty code).
      let badNestedSchema = Data(
        """
        {"advisory":true,"error":{"category":"payload_import","code":"bad","disk_unchanged":true,"schema_version":2,"summary":"x"},"event_sequence":2,"kind":"error_notice","schema_version":1}
        """.utf8
      )
      XCTAssertThrowsError(try TypedHelperProgressCodec.decodeEvent(badNestedSchema)) { error in
        XCTAssertEqual(error as? TypedHelperProgressCodecError, .unsupportedSchema(2))
      }

      // Nested error summary gets re-sanitized on decode (stripping ANSI/newlines).
      let dirtyNestedSummary = Data(
        """
        {"advisory":true,"error":{"category":"payload_import","code":"bad","disk_unchanged":true,"schema_version":1,"summary":"Line1\\nLine2"},"event_sequence":2,"kind":"error_notice","schema_version":1}
        """.utf8
      )
      let sanitizedDecoded = try TypedHelperProgressCodec.decodeEvent(dirtyNestedSummary)
      XCTAssertEqual(sanitizedDecoded.error?.summary, "Line1")

      // N6: Oversized nested error payloads (> 4,096 bytes encoded) are rejected
      // on decode even when the enclosing event stays below 128 KiB, and
      // oversized raw error codes are rejected as invalidField("error.code").
      let oversizedSummary = String(
        repeating: "s",
        count: TypedHelperErrorPayload.maximumEncodedBytes
      )
      let oversizedNestedJSON = Data(
        """
        {"advisory":true,"error":{"category":"payload_import","code":"bad","disk_unchanged":true,"schema_version":1,"summary":"\(oversizedSummary)"},"event_sequence":2,"kind":"error_notice","schema_version":1}
        """.utf8
      )
      XCTAssertThrowsError(try TypedHelperProgressCodec.decodeEvent(oversizedNestedJSON)) {
        error in
        XCTAssertEqual(error as? TypedHelperProgressCodecError, .oversizedPayload)
      }
      let oversizedCode = String(
        repeating: "c",
        count: TypedHelperErrorPayload.maximumCodeCharacters + 1
      )
      let badCodeNestedJSON = Data(
        """
        {"advisory":true,"error":{"category":"payload_import","code":"\(oversizedCode)","disk_unchanged":true,"schema_version":1,"summary":"x"},"event_sequence":2,"kind":"error_notice","schema_version":1}
        """.utf8
      )
      XCTAssertThrowsError(try TypedHelperProgressCodec.decodeEvent(badCodeNestedJSON)) { error in
        XCTAssertEqual(error as? TypedHelperProgressCodecError, .invalidField("error.code"))
      }
    }

    func testEngineXPCErrorBridgeRoundTripsPhase3ErrorsViaSecureCoding() throws {
      let cases: [(any Error, TypedHelperErrorPayload.Category, String, Bool)] = [
        (
          HelperCatalogAuthError.catalogRollback(stored: 41, candidate: 40),
          .catalogAuthentication, "catalog_rollback", true
        ),
        (
          HelperCatalogAuthError.unsupportedOperation("repair-installed-system"),
          .catalogAuthentication, "unsupported_operation", true
        ),
        (
          HardenedPayloadImportError.hardlinkedSource("payload"),
          .payloadImport, "hardlinked_source", true
        ),
        (
          HardenedPayloadImportError.insufficientDiskSpace("payload"),
          .insufficientDiskSpace, "enospc_payload", true
        ),
        (
          EngineHandoffImportError.hardlinkedSource("payload"),
          .payloadImport, "hardlinked_source", true
        ),
        (
          EngineHandoffImportError.nonRegularSource("payload"),
          .payloadImport, "non_regular_source", true
        ),
        (
          EngineHandoffImportError.sanitizationFailed("payload"),
          .payloadImport, "sanitization_failed", true
        ),
        (
          EngineHandoffImportError.sizeMismatch("payload"),
          .payloadImport, "size_mismatch", true
        ),
        (
          EngineHandoffImportError.digestMismatch("payload"),
          .payloadImport, "digest_mismatch", true
        ),
        (
          EngineHandoffImportError.insufficientDiskSpace("payload"),
          .insufficientDiskSpace, "enospc_payload", true
        ),
      ]
      for (sourceError, expectedCategory, expectedCode, expectedDiskUnchanged) in cases {
        let bridged = EngineXPCErrorBridge.serviceError(for: sourceError)
        XCTAssertEqual(bridged.domain, EngineXPCErrorBridge.typedErrorDomain)
        let archived = try NSKeyedArchiver.archivedData(
          withRootObject: bridged,
          requiringSecureCoding: true
        )
        let unarchived = try XCTUnwrap(
          NSKeyedUnarchiver.unarchivedObject(ofClass: NSError.self, from: archived)
        )
        guard case .typedHelperError(let payload) = EngineXPCErrorBridge.submissionError(unarchived)
        else {
          return XCTFail("Expected typedHelperError for \(sourceError)")
        }
        XCTAssertEqual(payload.schemaVersion, 1)
        XCTAssertEqual(payload.category, expectedCategory)
        XCTAssertEqual(payload.code, expectedCode)
        XCTAssertEqual(payload.diskUnchanged, expectedDiskUnchanged)
      }

      // Malformed typed error payload degrades safely to helperRejected.
      let malformed = NSError(
        domain: EngineXPCErrorBridge.typedErrorDomain,
        code: 1,
        userInfo: [EngineXPCErrorBridge.typedErrorPayloadKey: Data("not-json".utf8)]
      )
      XCTAssertEqual(
        EngineXPCErrorBridge.submissionError(malformed),
        .helperRejected(domain: EngineXPCErrorBridge.typedErrorDomain, code: 1)
      )
    }

    func testFourToThreeLineRollbackEmitsTypedJournalResetEvent() async throws {
      let root = FileManager.default.temporaryDirectory.appendingPathComponent(
        "omarchy-typed-rollback-\(UUID().uuidString.lowercased())",
        isDirectory: true
      )
      try FileManager.default.createDirectory(
        at: root,
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
      defer { try? FileManager.default.removeItem(at: root) }

      let journalURL = root.appendingPathComponent("run.jsonl")
      let bindingDigest = SHA256Digest(hashing: Data("rollback-binding".utf8)).rawValue
      let hub = TypedHelperProgressHub()
      let typedSink = RecordingTypedSink()
      let rawSink = RecordingRawJournalSink()
      let (runID, subID) = hub.beginRun(
        bindingDigest: bindingDigest,
        submitterTypedSink: typedSink,
        submitterJournalSink: rawSink
      )
      defer { hub.endRun(runID: runID, submitterSubscriberID: subID) }

      let bridge = TypedHelperProgressJournalBridge(hub: hub)
      let tailer = EngineJournalTailer(
        journalURL: journalURL,
        expectedOwner: geteuid(),
        pollInterval: .milliseconds(15),
        sink: bridge
      )
      await tailer.start()

      // Verify `startsWithSequenceOne` parity with LiveInstallJournalModel:
      // accepts integer 1 (even after blank lines), rejects boolean `true` and float `1.0`.
      XCTAssertTrue(
        TypedHelperProgressJournalBridge.startsWithSequenceOne(
          Data("\n{\"sequence\":1,\"type\":\"inspection\"}\n".utf8)
        )
      )
      XCTAssertFalse(
        TypedHelperProgressJournalBridge.startsWithSequenceOne(
          Data("{\"sequence\":true,\"type\":\"inspection\"}\n".utf8)
        )
      )
      XCTAssertFalse(
        TypedHelperProgressJournalBridge.startsWithSequenceOne(
          Data("{\"sequence\":1.0,\"type\":\"inspection\"}\n".utf8)
        )
      )

      let fourLines = """
        {"sequence":1,"type":"inspection"}
        {"sequence":2,"type":"inventory"}
        {"sequence":3,"type":"plan"}
        {"sequence":4,"type":"event"}

        """
      try atomicWrite0600(Data(fourLines.utf8), to: journalURL)
      let observedFirst = await waitUntil(timeout: .seconds(3)) { typedSink.events.count >= 1 }
      XCTAssertTrue(observedFirst, "Expected tailer to deliver initial 4-line journal")

      // Atomic os.replace publishing the 3-line rolled-back journal.
      let threeLines = """
        {"sequence":1,"type":"inspection"}
        {"sequence":2,"type":"inventory"}
        {"sequence":3,"type":"plan"}

        """
      try atomicWrite0600(Data(threeLines.utf8), to: journalURL)
      let observedReset = await waitUntil(timeout: .seconds(3)) { typedSink.events.count >= 2 }
      XCTAssertTrue(observedReset, "Expected tailer to deliver 3-line rolled-back journal")
      await tailer.stop()

      let events = typedSink.events
      XCTAssertEqual(events.map(\.kind), [.journalAppend, .journalReset])
      XCTAssertEqual(events[0].journalLines, Data(fourLines.utf8))
      XCTAssertEqual(events[1].journalLines, Data(threeLines.utf8))
      XCTAssertEqual(rawSink.chunks.count, 2)
      XCTAssertEqual(rawSink.chunks[1], Data(threeLines.utf8))
    }

    func testReconnectReplayMaintainsMonotonicSequencesSignalsOverflowResyncAndCleansUpOnEndRun()
      throws
    {
      let root = FileManager.default.temporaryDirectory.appendingPathComponent(
        "omarchy-typed-b6-\(UUID().uuidString.lowercased())",
        isDirectory: true
      )
      defer { try? FileManager.default.removeItem(at: root) }
      try FileManager.default.createDirectory(
        at: root,
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
      let bindingDigest = SHA256Digest(hashing: Data("b6-binding".utf8)).rawValue
      let journalURL = try XCTUnwrap(
        EngineJournalLocator.journalURL(
          workingDirectory: root,
          bindingDigest: bindingDigest
        )
      )
      try FileManager.default.createDirectory(
        at: journalURL.deletingLastPathComponent(),
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
      try atomicWrite0600(Data("{\"sequence\":1,\"type\":\"inspection\"}\n".utf8), to: journalURL)

      // 1. Hub attach with live events arriving concurrently during snapshot read
      //    and overflowing the bounded pending queue (cap = 2):
      //    - inline replay reserves monotonic start sequence from the hub,
      //    - drained events are re-stamped strictly > replay sequence,
      //    - overflow emits explicit `.resyncRequired` instead of silent drop,
      //    - `endRun` removes ALL reconnected subscribers.
      let hub = TypedHelperProgressHub(maximumPendingDeliveries: 2)
      let submitterSink = RecordingTypedSink()
      let (runID, submitterSubID) = hub.beginRun(
        bindingDigest: bindingDigest,
        submitterTypedSink: submitterSink,
        submitterJournalSink: nil
      )
      hub.emitHelperPhase("importing_artifacts")
      hub.emitHelperPhase("executing_engine")

      let reconnectedSink = RecordingTypedSink()
      let (attachReply, reconnectedSubID) = try hub.attach(
        bindingDigest: bindingDigest,
        workingDirectory: root,
        expectedOwner: geteuid(),
        typedSink: reconnectedSink,
        journalSink: nil,
        embedReplayInReply: true,
        beforeSnapshotReadHook: {
          // Emit 4 live phases while attach is reading disk (> cap 2 -> overflow!).
          hub.emitHelperPhase("phase_a")
          hub.emitHelperPhase("phase_b")
          hub.emitHelperPhase("phase_c")
          hub.emitHelperPhase("phase_d")
        }
      )
      XCTAssertNotNil(reconnectedSubID)
      XCTAssertEqual(hub.activeSubscriberCount, 2)
      let replayStart = try XCTUnwrap(attachReply.replayStartEventSequence)
      XCTAssertGreaterThan(replayStart, 2)

      // Subsequent live phase emitted after attach completes.
      hub.emitHelperPhase("completed")

      // Deliver through client relay to verify end-to-end replay -> drain -> live monotonicity.
      let relayReceived = RecordingTypedSink()
      let relay = TypedEngineProgressClientRelay(
        typedHandler: { relayReceived.didEmitTypedProgress($0) },
        deferLiveDelivery: true
      )
      for liveEvent in reconnectedSink.events {
        relay.helperDidEmitTypedProgress(try TypedHelperProgressCodec.encode(liveEvent))
      }
      relay.deliverInlineReplayAndRelease(reply: attachReply)

      let finalEvents = relayReceived.events
      XCTAssertEqual(finalEvents.first?.kind, .reconnectedReplay)
      XCTAssertEqual(finalEvents.first?.eventSequence, replayStart)
      XCTAssertTrue(finalEvents.contains(where: { $0.kind == .resyncRequired }))
      XCTAssertEqual(finalEvents.last?.helperPhase, "completed")
      // Every delivered eventSequence must be strictly monotonically increasing.
      for index in 1..<finalEvents.count {
        XCTAssertGreaterThan(
          finalEvents[index].eventSequence,
          finalEvents[index - 1].eventSequence,
          "Sequence regression at index \(index): \(finalEvents.map(\.eventSequence))"
        )
      }

      // Ending the run removes BOTH submitter and reconnected subscribers.
      hub.endRun(runID: runID, submitterSubscriberID: submitterSubID)
      XCTAssertEqual(hub.activeSubscriberCount, 0)

      // 2. Client relay buffer overflow (cap = 2) emits explicit `.resyncRequired`.
      let clientOverflowEvents = RecordingTypedSink()
      let smallRelay = TypedEngineProgressClientRelay(
        typedHandler: { clientOverflowEvents.didEmitTypedProgress($0) },
        deferLiveDelivery: true,
        maximumBufferedDeliveries: 2
      )
      for seq: UInt64 in 10...14 {
        let ev = TypedHelperProgressEvent(
          eventSequence: seq,
          bindingDigest: bindingDigest,
          kind: .helperPhase,
          helperPhase: "live_\(seq)",
          advisory: true
        )
        smallRelay.helperDidEmitTypedProgress(try TypedHelperProgressCodec.encode(ev))
      }
      let emptyReply = TypedHelperAttachReply(
        bindingDigest: bindingDigest,
        isActive: true,
        hasDurableJournal: false,
        journalOffsetBytes: 0,
        currentHelperPhase: "executing_engine",
        advisory: true
      )
      smallRelay.deliverInlineReplayAndRelease(reply: emptyReply)
      XCTAssertTrue(clientOverflowEvents.events.contains(where: { $0.kind == .resyncRequired }))
    }

    func testRunCompletionDuringReplayAndDrainDeliversPendingEventsAndReportsInactive() throws {
      let root = FileManager.default.temporaryDirectory.appendingPathComponent(
        "omarchy-typed-b6-1-\(UUID().uuidString.lowercased())",
        isDirectory: true
      )
      defer { try? FileManager.default.removeItem(at: root) }
      try FileManager.default.createDirectory(
        at: root,
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
      let bindingDigest = SHA256Digest(hashing: Data("b6-1-binding".utf8)).rawValue
      let journalURL = try XCTUnwrap(
        EngineJournalLocator.journalURL(
          workingDirectory: root,
          bindingDigest: bindingDigest
        )
      )
      try FileManager.default.createDirectory(
        at: journalURL.deletingLastPathComponent(),
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
      try atomicWrite0600(Data("{\"sequence\":1,\"type\":\"inspection\"}\n".utf8), to: journalURL)

      // Case 1: Run finishes (`completed` + `endRun`) DURING snapshot read (`beforeSnapshotReadHook`).
      do {
        let hub = TypedHelperProgressHub()
        let (runID, submitterSubID) = hub.beginRun(
          bindingDigest: bindingDigest,
          submitterTypedSink: RecordingTypedSink(),
          submitterJournalSink: nil
        )
        let sink = RecordingTypedSink()
        let (reply, subID) = try hub.attach(
          bindingDigest: bindingDigest,
          workingDirectory: root,
          expectedOwner: geteuid(),
          typedSink: sink,
          journalSink: nil,
          embedReplayInReply: true,
          beforeSnapshotReadHook: {
            hub.emitHelperPhase("completed")
            hub.endRun(runID: runID, submitterSubscriberID: submitterSubID)
          }
        )
        XCTAssertFalse(reply.isActive)
        XCTAssertNil(subID)
        XCTAssertEqual(hub.activeSubscriberCount, 0)
        XCTAssertTrue(sink.events.contains(where: { $0.helperPhase == "completed" }))
      }

      // Case 2: Run finishes DURING drain loop while delivering an earlier buffered event.
      do {
        final class ReentrantEndRunSink: TypedHelperProgressSink, @unchecked Sendable {
          private let lock = NSLock()
          private var storage = [TypedHelperProgressEvent]()
          private var triggered = false
          var onFirstEvent: (@Sendable () -> Void)?

          var events: [TypedHelperProgressEvent] { lock.withLock { storage } }

          func didEmitTypedProgress(_ event: TypedHelperProgressEvent) {
            let trigger = lock.withLock { () -> (@Sendable () -> Void)? in
              storage.append(event)
              if !triggered {
                triggered = true
                return onFirstEvent
              }
              return nil
            }
            trigger?()
          }
        }

        let hub = TypedHelperProgressHub()
        let (runID, submitterSubID) = hub.beginRun(
          bindingDigest: bindingDigest,
          submitterTypedSink: RecordingTypedSink(),
          submitterJournalSink: nil
        )
        let sink = ReentrantEndRunSink()
        sink.onFirstEvent = {
          hub.emitHelperPhase("completed")
          hub.endRun(runID: runID, submitterSubscriberID: submitterSubID)
        }
        let (reply, subID) = try hub.attach(
          bindingDigest: bindingDigest,
          workingDirectory: root,
          expectedOwner: geteuid(),
          typedSink: sink,
          journalSink: nil,
          embedReplayInReply: true,
          beforeSnapshotReadHook: {
            hub.emitHelperPhase("executing_engine")
          }
        )
        XCTAssertFalse(reply.isActive)
        XCTAssertNil(subID)
        XCTAssertEqual(hub.activeSubscriberCount, 0)
        XCTAssertEqual(sink.events.compactMap(\.helperPhase), ["executing_engine", "completed"])
      }

      // Case 3 (B6.1): Run transitions from pre-binding (`activeBindingDigest == nil`)
      // to active (`setActiveBindingDigest(bindingDigest)`) DURING snapshot read.
      // `attach` must return `isActive == true` paired with a live `subscriberID != nil`,
      // deliver both buffered and subsequent live events, and detach cleanly on `endRun`.
      do {
        let hub = TypedHelperProgressHub()
        let (runID, submitterSubID) = hub.beginRun(
          bindingDigest: nil,
          submitterTypedSink: RecordingTypedSink(),
          submitterJournalSink: nil
        )
        hub.emitHelperPhase("authenticating_catalog")
        let sink = RecordingTypedSink()
        let (reply, subID) = try hub.attach(
          bindingDigest: bindingDigest,
          workingDirectory: root,
          expectedOwner: geteuid(),
          typedSink: sink,
          journalSink: nil,
          embedReplayInReply: true,
          beforeSnapshotReadHook: {
            hub.setActiveBindingDigest(bindingDigest)
            hub.emitHelperPhase("importing_artifacts")
          }
        )
        XCTAssertTrue(reply.isActive)
        XCTAssertNotNil(subID)
        XCTAssertEqual(reply.currentHelperPhase, "importing_artifacts")
        XCTAssertEqual(hub.activeSubscriberCount, 2)

        hub.emitHelperPhase("executing_engine")
        XCTAssertEqual(
          sink.events.compactMap(\.helperPhase),
          ["importing_artifacts", "executing_engine"]
        )

        hub.endRun(runID: runID, submitterSubscriberID: submitterSubID)
        XCTAssertEqual(hub.activeSubscriberCount, 0)
      }

      // Case 4 (N7): Ended overflowed subscriber emits `.resyncRequired` using its
      // own frozen run-scoped `lastHelperPhase`, never leaking a subsequent run's
      // global `currentHelperPhase` — even when a second run restarts AND ends on
      // the exact same `bindingDigest`.
      do {
        let hub = TypedHelperProgressHub(maximumPendingDeliveries: 1)
        let (run1ID, submitter1ID) = hub.beginRun(
          bindingDigest: bindingDigest,
          submitterTypedSink: RecordingTypedSink(),
          submitterJournalSink: nil
        )
        let sink = RecordingTypedSink()
        let (reply, subID) = try hub.attach(
          bindingDigest: bindingDigest,
          workingDirectory: root,
          expectedOwner: geteuid(),
          typedSink: sink,
          journalSink: nil,
          embedReplayInReply: true,
          beforeSnapshotReadHook: {
            hub.emitHelperPhase("run1_phase_a")
            hub.emitHelperPhase("run1_phase_b")
            hub.endRun(runID: run1ID, submitterSubscriberID: submitter1ID)
            let (run2ID, submitter2ID) = hub.beginRun(
              bindingDigest: bindingDigest,
              submitterTypedSink: RecordingTypedSink(),
              submitterJournalSink: nil
            )
            hub.emitHelperPhase("run2_same_binding_phase")
            hub.endRun(runID: run2ID, submitterSubscriberID: submitter2ID)
          }
        )
        XCTAssertFalse(reply.isActive)
        XCTAssertNil(subID)
        let resync = try XCTUnwrap(sink.events.first(where: { $0.kind == .resyncRequired }))
        XCTAssertEqual(resync.helperPhase, "run1_phase_b")
      }
    }

    func testAttachSpanningJournalRetirementAndRecreationDeliversReplacementIntact() throws {
      let root = FileManager.default.temporaryDirectory.appendingPathComponent(
        "omarchy-journal-retire-\(UUID().uuidString.lowercased())",
        isDirectory: true
      )
      try FileManager.default.createDirectory(
        at: root,
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
      defer { try? FileManager.default.removeItem(at: root) }

      let bindingDigest = SHA256Digest(hashing: Data("b6-1a-retire".utf8)).rawValue
      let journalURL = try XCTUnwrap(
        EngineJournalLocator.journalURL(workingDirectory: root, bindingDigest: bindingDigest)
      )
      try FileManager.default.createDirectory(
        at: journalURL.deletingLastPathComponent(),
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
      let retiredFourLineJournal = Data(
        """
        {"sequence":1,"type":"inspection","detail":"prior-uncommitted-run-record-one"}
        {"sequence":2,"type":"inventory","detail":"prior-uncommitted-run-record-two"}
        {"sequence":3,"type":"plan","detail":"prior-uncommitted-run-record-three"}
        {"sequence":4,"type":"event","name":"apfs_preparation_started","detail":"uncommitted"}

        """.utf8
      )
      let replacementLine1 = Data("{\"sequence\":1,\"type\":\"inspection\"}\n".utf8)
      let replacementLine2 = Data("{\"sequence\":2,\"type\":\"inventory\"}\n".utf8)
      XCTAssertLessThan(
        replacementLine1.count + replacementLine2.count,
        retiredFourLineJournal.count
      )

      // Sub-case A: Client attaches right after `setActiveBindingDigest` (reading the
      // retired 4-line uncommitted journal), then reconciliation retires that journal
      // and a fresh replacement journal emits shorter lines 1 & 2. Both raw and typed
      // sinks (through `TypedEngineProgressClientRelay`) must receive lines 1 & 2 intact.
      do {
        try atomicWrite0600(retiredFourLineJournal, to: journalURL)
        let hub = TypedHelperProgressHub()
        let (runID, submitterSubID) = hub.beginRun(
          bindingDigest: nil,
          submitterTypedSink: RecordingTypedSink(),
          submitterJournalSink: nil
        )
        hub.setActiveBindingDigest(bindingDigest)

        let rawChunks = RecordingJournalSink()
        let typedEvents = RecordingTypedSink()
        let relay = TypedEngineProgressClientRelay(
          journalHandler: { rawChunks.journalDidAppend($0) },
          typedHandler: { typedEvents.didEmitTypedProgress($0) },
          deferLiveDelivery: true
        )
        let (reply, subID) = try hub.attach(
          bindingDigest: bindingDigest,
          workingDirectory: root,
          expectedOwner: geteuid(),
          typedSink: XPCTypedProgressSink(client: relay),
          journalSink: XPCJournalProgressSink(client: relay),
          embedReplayInReply: true
        )
        XCTAssertTrue(reply.isActive)
        XCTAssertNotNil(subID)
        XCTAssertEqual(reply.journalOffsetBytes, UInt64(retiredFourLineJournal.count))
        relay.deliverInlineReplayAndRelease(reply: reply)

        // Simulate UncommittedAPFSJournalReconciler retiring the uncommitted journal,
        // followed by a fresh bridge emitting the replacement journal from sequence 1.
        try FileManager.default.removeItem(at: journalURL)
        hub.noteJournalRetired(bindingDigest: bindingDigest)
        let bridge = TypedHelperProgressJournalBridge(hub: hub, expectFreshJournal: true)
        bridge.journalDidAppend(replacementLine1)
        bridge.journalDidAppend(replacementLine2)

        XCTAssertTrue(
          typedEvents.events.contains(where: {
            $0.kind == .journalReset && $0.journalLines == replacementLine1
          })
        )
        XCTAssertTrue(
          typedEvents.events.contains(where: {
            $0.kind == .journalAppend && $0.journalLines == replacementLine2
          })
        )
        let rawStrings = rawChunks.chunks.compactMap { String(data: $0, encoding: .utf8) }
        XCTAssertTrue(rawStrings.contains(String(decoding: replacementLine1, as: UTF8.self)))
        XCTAssertTrue(rawStrings.contains(String(decoding: replacementLine2, as: UTF8.self)))

        hub.endRun(runID: runID, submitterSubscriberID: submitterSubID)
        XCTAssertEqual(hub.activeSubscriberCount, 0)
      }

      // Sub-case B: Retirement and replacement line 1 happen WHILE the reconnecting
      // subscriber is still `isReplaying == true` (draining after snapping the retired
      // 4-line journal). `noteJournalRetired` must reset its buffered offset to 0 so
      // replacement lines 1 & 2 are delivered intact without trimming.
      do {
        final class ReentrantRetireSink: TypedHelperProgressSink, @unchecked Sendable {
          private let lock = NSLock()
          private var storage = [TypedHelperProgressEvent]()
          private var triggered = false
          var onFirstEvent: (@Sendable () -> Void)?

          var events: [TypedHelperProgressEvent] { lock.withLock { storage } }

          func didEmitTypedProgress(_ event: TypedHelperProgressEvent) {
            let trigger = lock.withLock { () -> (@Sendable () -> Void)? in
              storage.append(event)
              if !triggered {
                triggered = true
                return onFirstEvent
              }
              return nil
            }
            trigger?()
          }
        }

        try atomicWrite0600(retiredFourLineJournal, to: journalURL)
        let hub = TypedHelperProgressHub()
        let (runID, submitterSubID) = hub.beginRun(
          bindingDigest: bindingDigest,
          submitterTypedSink: RecordingTypedSink(),
          submitterJournalSink: nil
        )
        let rawSink = RecordingJournalSink()
        let typedSink = ReentrantRetireSink()
        typedSink.onFirstEvent = {
          hub.noteJournalRetired(bindingDigest: bindingDigest)
          // Even without `expectFreshJournal: true`, `noteJournalRetired` alone
          // resets the replaying subscriber's offset so initial replacement lines
          // emitted as `.journalAppend` are never trimmed against the retired journal.
          let bridge = TypedHelperProgressJournalBridge(hub: hub, expectFreshJournal: false)
          bridge.journalDidAppend(replacementLine1)
          bridge.journalDidAppend(replacementLine2)
        }
        let (reply, subID) = try hub.attach(
          bindingDigest: bindingDigest,
          workingDirectory: root,
          expectedOwner: geteuid(),
          typedSink: typedSink,
          journalSink: rawSink,
          embedReplayInReply: true,
          beforeSnapshotReadHook: {
            hub.emitHelperPhase("reconciling_journal")
          }
        )
        XCTAssertTrue(reply.isActive)
        XCTAssertNotNil(subID)
        let deliveredTypedLines = typedSink.events.compactMap(\.journalLines)
        XCTAssertEqual(deliveredTypedLines, [replacementLine1, replacementLine2])
        XCTAssertEqual(rawSink.chunks, [replacementLine1, replacementLine2])

        hub.endRun(runID: runID, submitterSubscriberID: submitterSubID)
        XCTAssertEqual(hub.activeSubscriberCount, 0)
      }
    }

    func testClientRelayDoesNotSuppressShorterJournalAppendAfterBufferedRollback() throws {
      let bindingDigest = SHA256Digest(hashing: Data("b6-2-rollback".utf8)).rawValue
      let fourLineSnapshot = Data(
        """
        {"sequence":1,"type":"inspection"}
        {"sequence":2,"type":"inventory"}
        {"sequence":3,"type":"plan"}
        {"sequence":4,"type":"event"}

        """.utf8
      )
      let threeLineReset = Data(
        """
        {"sequence":1,"type":"inspection"}
        {"sequence":2,"type":"inventory"}
        {"sequence":3,"type":"plan"}

        """.utf8
      )
      let shorterFourthLine = Data("{\"sequence\":4,\"type\":\"ok\"}\n".utf8)
      let fifthLine = Data("{\"sequence\":5,\"type\":\"completion\"}\n".utf8)

      // Verify offsets satisfy the exact bug trigger: rewritten journal + shorter
      // 4th line is STILL shorter than the pre-reset 4-line snapshot!
      let preResetOffset = UInt64(fourLineSnapshot.count)
      let postResetOffset = UInt64(threeLineReset.count)
      let shorterAppendOffset = postResetOffset + UInt64(shorterFourthLine.count)
      XCTAssertLessThan(shorterAppendOffset, preResetOffset)

      let received = RecordingTypedSink()
      let relay = TypedEngineProgressClientRelay(
        typedHandler: { received.didEmitTypedProgress($0) },
        deferLiveDelivery: true
      )

      // Buffer rollback reset + subsequent shorter append BEFORE reply arrives.
      let resetEvent = TypedHelperProgressEvent(
        eventSequence: 6,
        bindingDigest: bindingDigest,
        kind: .journalReset,
        helperPhase: "executing_engine",
        journalLines: threeLineReset,
        journalOffsetBytes: postResetOffset,
        advisory: true
      )
      let shorterAppendEvent = TypedHelperProgressEvent(
        eventSequence: 7,
        bindingDigest: bindingDigest,
        kind: .journalAppend,
        helperPhase: "executing_engine",
        journalLines: shorterFourthLine,
        journalOffsetBytes: shorterAppendOffset,
        advisory: true
      )
      relay.helperDidEmitTypedProgress(try TypedHelperProgressCodec.encode(resetEvent))
      relay.helperDidEmitTypedProgress(try TypedHelperProgressCodec.encode(shorterAppendEvent))

      let attachReply = TypedHelperAttachReply(
        bindingDigest: bindingDigest,
        isActive: true,
        hasDurableJournal: true,
        journalOffsetBytes: preResetOffset,
        currentHelperPhase: "executing_engine",
        replayedJournalLines: fourLineSnapshot,
        replayStartEventSequence: 5,
        advisory: true
      )
      relay.deliverInlineReplayAndRelease(reply: attachReply)

      // Live append after switching out of deferral.
      let liveEvent = TypedHelperProgressEvent(
        eventSequence: 8,
        bindingDigest: bindingDigest,
        kind: .journalAppend,
        helperPhase: "executing_engine",
        journalLines: fifthLine,
        journalOffsetBytes: shorterAppendOffset + UInt64(fifthLine.count),
        advisory: true
      )
      relay.helperDidEmitTypedProgress(try TypedHelperProgressCodec.encode(liveEvent))

      XCTAssertEqual(
        received.events.map(\.kind),
        [.reconnectedReplay, .journalReset, .journalAppend, .journalAppend]
      )
      XCTAssertEqual(received.events.map(\.eventSequence), [5, 6, 7, 8])
      XCTAssertEqual(received.events[2].journalLines, shorterFourthLine)
      XCTAssertEqual(received.events[3].journalLines, fifthLine)
    }

    func testLoopbackXPCAuthenticatedDirectFDSubmitHasZeroAppCopyAndEnforcesRollback() async throws
    {
      let fixture = try makeLoopbackFixture(sequence: 41)
      defer { try? FileManager.default.removeItem(at: fixture.root) }

      let executor = ControllableJournalExecutor(
        transcript: fixture.executionTranscript,
        pauseAfterLineCount: nil
      )
      let server = ClosedEngineHelperServer(
        workingDirectory: fixture.helperWorkingDir,
        executor: executor,
        credentialValidator: AcceptingTypedCredentialValidator(),
        catalogAuthenticator: fixture.authenticator,
        requireCatalogAuthentication: true
      )
      let endpoint = ClosedEngineXPCServiceEndpoint(server: server, version: "29")
      let listenerDelegate = LoopbackXPCListenerDelegate(endpoint: endpoint)
      let listener = NSXPCListener.anonymous()
      listener.delegate = listenerDelegate
      listener.resume()
      defer { listener.invalidate() }
      let listenerEndpoint = listener.endpoint

      let matchingRequirement = "cdhash H\"\(try Self.currentProcessCodeHash())\""
      let typedRecorder = RecordingTypedSink()
      let rawRecorder = RecordingRawJournalSink()
      let submitter = try AuthenticatedEngineXPCSubmitter(
        machServiceName: "com.example.omarchy.test.loopback",
        helperCodeSigningRequirement: matchingRequirement,
        journalProgress: { chunk in rawRecorder.journalDidAppend(chunk) },
        typedProgress: { event in typedRecorder.didEmitTypedProgress(event) },
        connectionFactory: {
          NSXPCConnection(listenerEndpoint: listenerEndpoint)
        }
      )

      // Spy on PreparedEngineHandoff right before XPC submit to prove ZERO
      // redundant app-side copy of payload/engine/metadata in handoffDirectory.
      final class SpySubmitter: EngineHandoffSubmitting, @unchecked Sendable {
        private let inner: AuthenticatedEngineXPCSubmitter
        private let lock = NSLock()
        private var observedTransferMode: HandoffArtifactTransferMode?
        private var payloadCopiedInHandoffDir: Bool?

        init(inner: AuthenticatedEngineXPCSubmitter) {
          self.inner = inner
        }

        func submit(
          _ handoff: PreparedEngineHandoff,
          authorization: MachineOwnerAuthorization,
          operation: EngineHandoffOperation
        ) async throws -> Data {
          let payloadInPackage = handoff.packageURL.appendingPathComponent(
            handoff.payloadURL.lastPathComponent
          )
          lock.withLock {
            observedTransferMode = handoff.transferMode
            payloadCopiedInHandoffDir = FileManager.default.fileExists(
              atPath: payloadInPackage.path
            )
          }
          return try await inner.submit(
            handoff,
            authorization: authorization,
            operation: operation
          )
        }

        var mode: HandoffArtifactTransferMode? { lock.withLock { observedTransferMode } }
        var hadPayloadCopy: Bool? { lock.withLock { payloadCopiedInHandoffDir } }
      }

      let spy = SpySubmitter(inner: submitter)
      let process = ClosedEngineHandoffProcess(
        assets: fixture.assets,
        handoffDirectory: fixture.appHandoffDir,
        submitter: spy,
        authorization: try MachineOwnerAuthorization(
          username: "owner",
          password: Data("secret".utf8)
        ),
        restoreImage: fixture.restoreImage,
        recoveryTemplate: nil,
        catalogEnvelope: fixture.catalogEnvelope,
        transferMode: .directFileDescriptors
      )

      let transcript = try await ClosedEngineProcessAdapter().execute(
        fixture.candidateRequest,
        approval: fixture.approval,
        authorization: GrantedTypedAuthorization(),
        process: process
      )
      XCTAssertEqual(transcript.completion, .awaitingRecovery)
      XCTAssertEqual(spy.mode, .directFileDescriptors)
      XCTAssertEqual(spy.hadPayloadCopy, false)

      // Wait briefly for fire-and-forget advisory callbacks to flush over XPC.
      try await Task.sleep(for: .milliseconds(80))
      let phases = typedRecorder.events.compactMap(\.helperPhase)
      XCTAssertTrue(phases.contains("importing_artifacts"))
      XCTAssertTrue(phases.contains("authenticating_catalog"))
      XCTAssertTrue(phases.contains("executing_engine"))
      XCTAssertTrue(phases.contains("completed"))
      XCTAssertEqual(
        rawRecorder.text,
        String(decoding: fixture.executionTranscript, as: UTF8.self)
      )

      // Replay an older catalog sequence (seq 40 < stored 41) over real XPC:
      // helper rejects with typedHelperError(.catalogAuthentication, "catalog_rollback").
      let olderFixture = try makeLoopbackFixture(
        root: fixture.root,
        helperWorkingDir: fixture.helperWorkingDir,
        privateKey: fixture.privateKey,
        sequence: 40
      )
      let olderProcess = ClosedEngineHandoffProcess(
        assets: olderFixture.assets,
        handoffDirectory: olderFixture.appHandoffDir,
        submitter: submitter,
        authorization: try MachineOwnerAuthorization(
          username: "owner",
          password: Data("secret".utf8)
        ),
        restoreImage: olderFixture.restoreImage,
        recoveryTemplate: nil,
        catalogEnvelope: olderFixture.catalogEnvelope,
        transferMode: .directFileDescriptors
      )
      do {
        _ = try await ClosedEngineProcessAdapter().execute(
          olderFixture.candidateRequest,
          approval: olderFixture.approval,
          authorization: GrantedTypedAuthorization(),
          process: olderProcess
        )
        XCTFail("Expected rollback rejection over XPC")
      } catch let error as EngineXPCSubmissionError {
        guard case .typedHelperError(let payload) = error else {
          return XCTFail("Expected typedHelperError, got \(error)")
        }
        XCTAssertEqual(payload.category, .catalogAuthentication)
        XCTAssertEqual(payload.code, "catalog_rollback")
        XCTAssertTrue(payload.diskUnchanged)
      }
    }

    func testDisconnectCancellationAndReconnectReplaysDurableJournalWithoutStateLoss() async throws
    {
      let fixture = try makeLoopbackFixture(sequence: 42)
      defer { try? FileManager.default.removeItem(at: fixture.root) }

      let executor = ControllableJournalExecutor(
        transcript: fixture.executionTranscript,
        pauseAfterLineCount: 3
      )
      let server = ClosedEngineHelperServer(
        workingDirectory: fixture.helperWorkingDir,
        executor: executor,
        credentialValidator: AcceptingTypedCredentialValidator(),
        catalogAuthenticator: fixture.authenticator,
        requireCatalogAuthentication: true
      )
      let endpoint = ClosedEngineXPCServiceEndpoint(server: server, version: "29")
      let listenerDelegate = LoopbackXPCListenerDelegate(endpoint: endpoint)
      let listener = NSXPCListener.anonymous()
      listener.delegate = listenerDelegate
      listener.resume()
      defer { listener.invalidate() }
      let listenerEndpoint = listener.endpoint

      let matchingRequirement = "cdhash H\"\(try Self.currentProcessCodeHash())\""
      let submitter1 = try AuthenticatedEngineXPCSubmitter(
        machServiceName: "com.example.omarchy.test.reconnect",
        helperCodeSigningRequirement: matchingRequirement,
        connectionFactory: {
          NSXPCConnection(listenerEndpoint: listenerEndpoint)
        }
      )

      let process1 = ClosedEngineHandoffProcess(
        assets: fixture.assets,
        handoffDirectory: fixture.appHandoffDir,
        submitter: submitter1,
        authorization: try MachineOwnerAuthorization(
          username: "owner",
          password: Data("secret".utf8)
        ),
        restoreImage: fixture.restoreImage,
        recoveryTemplate: nil,
        catalogEnvelope: fixture.catalogEnvelope,
        transferMode: .directFileDescriptors
      )

      // Launch submit on Task 1 and wait until the helper has durably written
      // 3 lines to the root-owned journal and is paused mid-flight.
      let submitTask = Task {
        try await ClosedEngineProcessAdapter().execute(
          fixture.candidateRequest,
          approval: fixture.approval,
          authorization: GrantedTypedAuthorization(),
          process: process1
        )
      }
      let reachedPause = await executor.waitUntilPaused(timeout: .seconds(5))
      if !reachedPause {
        submitTask.cancel()
        let outcome = await submitTask.result
        let calls = await executor.executeCallCount
        XCTFail(
          "Helper executor did not reach pause point within timeout; calls=\(calls), submitTask=\(outcome)"
        )
        return
      }

      // Simulate app cancellation / disconnect on Task 1: Task 1 unblocks
      // cleanly with CancellationError while the helper keeps running and
      // retains its durable journal on disk.
      submitTask.cancel()
      do {
        _ = try await submitTask.value
        XCTFail("Expected Task cancellation to unwind client wait")
      } catch is CancellationError {
        // Expected clean client cancellation.
      }

      // Reconnect from a fresh XPC client (`attachProgress`):
      let reconnectedEvents = RecordingTypedSink()
      let reconnectedRaw = RecordingRawJournalSink()
      let submitter2 = try AuthenticatedEngineXPCSubmitter(
        machServiceName: "com.example.omarchy.test.reconnect",
        helperCodeSigningRequirement: matchingRequirement,
        connectionFactory: {
          NSXPCConnection(listenerEndpoint: listenerEndpoint)
        }
      )
      let attachment = try await submitter2.attachProgress(
        bindingDigest: fixture.approval.identity.bindingDigest,
        onEvent: { event in reconnectedEvents.didEmitTypedProgress(event) },
        onJournalChunk: { chunk in reconnectedRaw.journalDidAppend(chunk) }
      )
      defer { attachment.detach() }

      XCTAssertTrue(attachment.reply.isActive)
      XCTAssertTrue(attachment.reply.hasDurableJournal)
      XCTAssertGreaterThan(attachment.reply.journalOffsetBytes, 0)

      // Resume the helper's execution so line 4 (completion) writes and finishes.
      await executor.resume()
      let didFinish = await executor.waitUntilFinished(timeout: .seconds(5))
      XCTAssertTrue(didFinish, "Helper executor did not finish within timeout")
      try await Task.sleep(for: .milliseconds(350))

      let kinds = reconnectedEvents.events.map(\.kind)
      XCTAssertTrue(kinds.contains(.reconnectedReplay))
      XCTAssertTrue(reconnectedEvents.events.compactMap(\.helperPhase).contains("completed"))
      for index in 1..<reconnectedEvents.events.count {
        XCTAssertGreaterThan(
          reconnectedEvents.events[index].eventSequence,
          reconnectedEvents.events[index - 1].eventSequence
        )
      }
      XCTAssertEqual(
        reconnectedRaw.text,
        String(decoding: fixture.executionTranscript, as: UTF8.self)
      )

      // Post-completion attach replays the full durable journal and reports isActive == false.
      let postCompletionEvents = RecordingTypedSink()
      let postAttachment = try await submitter2.attachProgress(
        bindingDigest: fixture.approval.identity.bindingDigest,
        onEvent: { event in postCompletionEvents.didEmitTypedProgress(event) }
      )
      defer { postAttachment.detach() }
      XCTAssertFalse(postAttachment.reply.isActive)
      XCTAssertTrue(postAttachment.reply.hasDurableJournal)
      let replayedData = postCompletionEvents.events
        .filter { $0.kind == .reconnectedReplay }
        .compactMap(\.journalLines)
        .reduce(into: Data()) { $0.append($1) }
      XCTAssertEqual(replayedData, fixture.executionTranscript)
    }

    func testPreCancelledSubmitTaskDoesNotInvokeHelperOrSendCredentials() async throws {
      let fixture = try makeLoopbackFixture(sequence: 43)
      defer { try? FileManager.default.removeItem(at: fixture.root) }

      let executor = ControllableJournalExecutor(
        transcript: fixture.executionTranscript,
        pauseAfterLineCount: nil
      )
      let server = ClosedEngineHelperServer(
        workingDirectory: fixture.helperWorkingDir,
        executor: executor,
        credentialValidator: AcceptingTypedCredentialValidator(),
        catalogAuthenticator: fixture.authenticator,
        requireCatalogAuthentication: true
      )
      let endpoint = ClosedEngineXPCServiceEndpoint(server: server, version: "29")
      let listenerDelegate = LoopbackXPCListenerDelegate(endpoint: endpoint)
      let listener = NSXPCListener.anonymous()
      listener.delegate = listenerDelegate
      listener.resume()
      defer { listener.invalidate() }
      let listenerEndpoint = listener.endpoint

      let matchingRequirement = "cdhash H\"\(try Self.currentProcessCodeHash())\""
      let submitter = try AuthenticatedEngineXPCSubmitter(
        machServiceName: "com.example.omarchy.test.cancelled",
        helperCodeSigningRequirement: matchingRequirement,
        connectionFactory: {
          NSXPCConnection(listenerEndpoint: listenerEndpoint)
        }
      )
      let process = ClosedEngineHandoffProcess(
        assets: fixture.assets,
        handoffDirectory: fixture.appHandoffDir,
        submitter: submitter,
        authorization: try MachineOwnerAuthorization(
          username: "owner",
          password: Data("secret".utf8)
        ),
        restoreImage: fixture.restoreImage,
        recoveryTemplate: nil,
        catalogEnvelope: fixture.catalogEnvelope,
        transferMode: .directFileDescriptors
      )

      let task = Task {
        withUnsafeCurrentTask { $0?.cancel() }
        return try await ClosedEngineProcessAdapter().execute(
          fixture.candidateRequest,
          approval: fixture.approval,
          authorization: GrantedTypedAuthorization(),
          process: process
        )
      }
      do {
        _ = try await task.value
        XCTFail("Expected CancellationError for pre-cancelled submission task")
      } catch is CancellationError {
        // Expected.
      }
      let executeCalls = await executor.executeCallCount
      XCTAssertEqual(executeCalls, 0)
    }

    // MARK: Helpers & Fixture

    private static func currentProcessCodeHash() throws -> String {
      var selfCode: SecCode?
      XCTAssertEqual(SecCodeCopySelf([], &selfCode), errSecSuccess)
      let code = try XCTUnwrap(selfCode)
      var staticCode: SecStaticCode?
      XCTAssertEqual(SecCodeCopyStaticCode(code, [], &staticCode), errSecSuccess)
      let resolvedStatic = try XCTUnwrap(staticCode)
      var info: CFDictionary?
      XCTAssertEqual(
        SecCodeCopySigningInformation(
          resolvedStatic, SecCSFlags(rawValue: kSecCSSigningInformation), &info
        ),
        errSecSuccess
      )
      let dict = try XCTUnwrap(info as? [String: Any])
      let digest = try XCTUnwrap(dict[kSecCodeInfoUnique as String] as? Data)
      XCTAssertFalse(digest.isEmpty)
      return digest.map { String(format: "%02x", $0) }.joined()
    }

    private func atomicWrite0600(_ data: Data, to url: URL) throws {
      let temp = url.appendingPathExtension("tmp-\(UUID().uuidString.lowercased())")
      try data.write(to: temp, options: .withoutOverwriting)
      try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: temp.path)
      guard Darwin.rename(temp.path, url.path) == 0 else {
        throw CocoaError(.fileWriteUnknown)
      }
    }

    private func waitUntil(
      timeout: Duration,
      condition: @escaping @Sendable () -> Bool
    ) async -> Bool {
      let deadline = ContinuousClock.now + timeout
      while ContinuousClock.now < deadline {
        if condition() { return true }
        try? await Task.sleep(for: .milliseconds(10))
      }
      return condition()
    }

    private struct LoopbackFixture {
      let root: URL
      let helperWorkingDir: URL
      let appHandoffDir: URL
      let privateKey: Curve25519.Signing.PrivateKey
      let authenticator: HelperCatalogAuthenticator
      let assets: PreparedInstallerAssets
      let candidateRequest: ClosedEngineCandidateRequest
      let approval: CandidateBoundPlanApproval
      let catalogEnvelope: HelperCatalogEnvelope
      let executionTranscript: Data
      let restoreImage: URL
    }

    private func makeLoopbackFixture(
      root existingRoot: URL? = nil,
      helperWorkingDir existingWorkingDir: URL? = nil,
      privateKey existingKey: Curve25519.Signing.PrivateKey? = nil,
      sequence: UInt64
    ) throws -> LoopbackFixture {
      let root =
        existingRoot
        ?? FileManager.default.temporaryDirectory.appendingPathComponent(
          "omarchy-xpc-loopback-\(UUID().uuidString.lowercased())",
          isDirectory: true
        )
      let helperWorkingDir =
        existingWorkingDir ?? root.appendingPathComponent("helper-work", isDirectory: true)
      let runRoot = root.appendingPathComponent(
        "run-\(sequence)-\(UUID().uuidString.lowercased())",
        isDirectory: true
      )
      let stagingDir = runRoot.appendingPathComponent("staging", isDirectory: true)
      let appHandoffDir = runRoot.appendingPathComponent("handoff", isDirectory: true)
      for dir in [root, helperWorkingDir, runRoot, stagingDir, appHandoffDir]
      where !FileManager.default.fileExists(atPath: dir.path) {
        try FileManager.default.createDirectory(
          at: dir,
          withIntermediateDirectories: true,
          attributes: [.posixPermissions: 0o700]
        )
      }

      let engineData = Data("engine-archive-bytes".utf8)
      let metadataData = Data(
        #"{"os_list":[{"omarchy_target":"apple-silicon-full-os","recovery_gui":"omarchy-native-v1"}]}"#
          .utf8)
      let payloadData = Data(repeating: 0x5A, count: 65_536)
      let restoreImageData = Data("signed-decoder-bytes".utf8)

      let engineURL = stagingDir.appendingPathComponent("engine.tar.gz")
      let metadataURL = stagingDir.appendingPathComponent("installer_data.json")
      let payloadURL = stagingDir.appendingPathComponent("omarchy.zip")
      let restoreImageURL = runRoot.appendingPathComponent(RestoreImageHelper.fileName)
      for (data, url, mode) in [
        (engineData, engineURL, 0o400),
        (metadataData, metadataURL, 0o400),
        (payloadData, payloadURL, 0o400),
        (restoreImageData, restoreImageURL, 0o755),
      ] {
        try data.write(to: url, options: .withoutOverwriting)
        try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: url.path)
      }

      let engineArtifact = try PinnedInstallerArtifact(
        role: "engine",
        sourceURL: URL(string: "https://downloads.example.com/engine.tar.gz")!,
        fileName: "engine.tar.gz",
        expectedDigest: SHA256Digest(hashing: engineData).rawValue,
        expectedSizeBytes: UInt64(engineData.count)
      )
      let metadataArtifact = try PinnedInstallerArtifact(
        role: "metadata",
        sourceURL: URL(string: "https://downloads.example.com/installer_data.json")!,
        fileName: "installer_data.json",
        expectedDigest: SHA256Digest(hashing: metadataData).rawValue,
        expectedSizeBytes: UInt64(metadataData.count)
      )
      let payloadArtifact = try PinnedInstallerArtifact(
        role: "payload",
        sourceURL: URL(string: "https://downloads.example.com/omarchy.zip")!,
        fileName: "omarchy.zip",
        expectedDigest: SHA256Digest(hashing: payloadData).rawValue,
        expectedSizeBytes: UInt64(payloadData.count)
      )
      let delivery = PinnedInstallerDelivery(
        engine: engineArtifact,
        metadata: metadataArtifact,
        payload: payloadArtifact
      )
      let engineVersion = "v0.9.0-omarchy.29"
      let record = PinnedInstallerRecord(
        deviceIdentifier: "apple,j314s",
        operation: "install",
        asahiInstallerTag: "v0.9.0",
        asahiInstallerRevision: String(repeating: "a", count: 40),
        asahiInstallerDataRevision: String(repeating: "b", count: 40),
        downstreamRevision: String(repeating: "c", count: 40),
        engineVersion: engineVersion,
        engineDigest: engineArtifact.expectedDigest,
        metadataDigest: metadataArtifact.expectedDigest,
        payloadDigest: payloadArtifact.expectedDigest,
        evidenceRevision: "evidence-loopback-\(sequence)",
        delivery: delivery
      )

      let issued = ISO8601DateFormatter().string(from: now.addingTimeInterval(-3_600))
      let catalogJSON = """
        {"schemaVersion":5,"channel":"stable","sequence":\(sequence),"issuedAt":"\(issued)","installer":{"minimumVersion":"2.5.0","latestVersion":"2.6.0","downloadURL":"https://downloads.example.com/Omarchy.zip"},"models":[{"deviceIdentifier":"apple,j314s","status":"enabled","asahiInstallerTag":"v0.9.0","asahiInstallerRevision":"\(record.asahiInstallerRevision)","asahiInstallerDataRevision":"\(record.asahiInstallerDataRevision)","downstreamRevision":"\(record.downstreamRevision)","engineVersion":"\(engineVersion)","engineDigest":"\(record.engineDigest)","metadataDigest":"\(record.metadataDigest)","payloadDigest":"\(record.payloadDigest)","evidenceRevision":"\(record.evidenceRevision)","engineArtifact":{"sourceURL":"\(engineArtifact.sourceURL.absoluteString)","fileName":"\(engineArtifact.fileName)","sizeBytes":\(engineArtifact.expectedSizeBytes)},"metadataArtifact":{"sourceURL":"\(metadataArtifact.sourceURL.absoluteString)","fileName":"\(metadataArtifact.fileName)","sizeBytes":\(metadataArtifact.expectedSizeBytes)},"payloadArtifact":{"sourceURL":"\(payloadArtifact.sourceURL.absoluteString)","fileName":"\(payloadArtifact.fileName)","sizeBytes":\(payloadArtifact.expectedSizeBytes)}}]}
        """
      let catalogPayload = Data(catalogJSON.utf8)
      let privateKey = existingKey ?? Curve25519.Signing.PrivateKey()
      let catalogSignature = try privateKey.signature(for: catalogPayload)
      let publicKey = privateKey.publicKey.rawRepresentation
      let trustRoot = try AppOwnedTrustRoot(
        rawRepresentation: publicKey,
        expectedFingerprint: SHA256Digest(hashing: publicKey).rawValue
      )
      let catalogIdentity = try AcceptedCatalogIdentity(
        sequence: sequence,
        payloadDigest: SHA256Digest(hashing: catalogPayload).rawValue
      )

      let candidate = ValidatedEngineCandidate(
        kind: "free",
        sourceIdentifier: "disk0s3",
        offsetBytes: 447_750_000_000,
        lengthBytes: 107_374_182_400,
        minimumInstallBytes: 67_501_226_240,
        minimumContainerBytes: 0
      )
      let provisionalGeometry = ObservedLiveGeometry(
        deviceIdentifier: "apple,j314s",
        systemStoreIdentifier: "disk0",
        layoutDigest: "",
        candidates: [candidate]
      )
      let layoutDigest = provisionalGeometry.computedLayoutDigest
      let liveGeometry = ObservedLiveGeometry(
        deviceIdentifier: "apple,j314s",
        systemStoreIdentifier: "disk0",
        layoutDigest: layoutDigest,
        candidates: [candidate]
      )
      let requiredSteps = ["enterOneTrueRecovery", "authenticateMachineOwner"]
      let planDigest = HelperCatalogAuthenticator.reconstructPlanDigest(
        deviceIdentifier: "apple,j314s",
        storeIdentifier: "disk0",
        layoutDigest: layoutDigest,
        candidateKind: "free",
        sourceIdentifier: "disk0s3",
        offsetBytes: candidate.offsetBytes,
        lengthBytes: candidate.lengthBytes,
        engineVersion: engineVersion,
        engineDigest: record.engineDigest,
        metadataDigest: record.metadataDigest,
        payloadDigest: record.payloadDigest,
        repairManifestDigest: nil,
        requiredHumanSteps: requiredSteps
      )
      let lines = [
        #"{"schema_version":1,"sequence":1,"type":"inspection","payload":{"device_identifier":"apple,j314s","support":"supported"}}"#,
        #"{"schema_version":1,"sequence":2,"type":"inventory","payload":{"layout_digest":"\#(layoutDigest)","system_store_identifier":"disk0","candidates":[{"kind":"free","source_identifier":"disk0s3","offset_bytes":447750000000,"length_bytes":107374182400,"minimum_install_bytes":67501226240,"minimum_container_bytes":0}]}}"#,
        #"{"schema_version":1,"sequence":3,"type":"plan","payload":{"plan_digest":"\#(planDigest)","device_identifier":"apple,j314s","store_identifier":"disk0","layout_digest":"\#(layoutDigest)","candidate_kind":"free","source_identifier":"disk0s3","offset_bytes":447750000000,"length_bytes":107374182400,"engine_version":"\#(engineVersion)","engine_digest":"\#(record.engineDigest)","metadata_digest":"\#(record.metadataDigest)","payload_digest":"\#(record.payloadDigest)","required_human_steps":["enterOneTrueRecovery","authenticateMachineOwner"]}}"#,
      ]
      let planningTranscript = Data((lines.joined(separator: "\n") + "\n").utf8)
      let completionLine =
        #"{"schema_version":1,"sequence":4,"type":"completion","payload":{"plan_digest":"\#(planDigest)","outcome":"awaiting_recovery"}}"#
      let executionTranscript = Data(
        (lines.joined(separator: "\n") + "\n" + completionLine + "\n").utf8
      )

      let candidateRequest = ClosedEngineCandidateRequest(
        planningTranscript: planningTranscript,
        catalogPayload: catalogPayload,
        catalogSignature: catalogSignature,
        trustRoot: trustRoot,
        validationTime: now,
        expectedChannel: "stable",
        isSealedCatalog: false
      )
      let candidateIdentity = try ClosedEngineProcessAdapter().candidateIdentity(
        for: candidateRequest
      )
      let approval = CandidateBoundPlanApproval(
        identity: candidateIdentity,
        approvedBindingDigest: candidateIdentity.bindingDigest
      )
      let assets = PreparedInstallerAssets(
        catalogIdentity: catalogIdentity,
        installer: record,
        engine: StagedInstallerArtifact(
          artifact: engineArtifact,
          fileURL: engineURL,
          reusedExistingFile: false
        ),
        metadata: StagedInstallerArtifact(
          artifact: metadataArtifact,
          fileURL: metadataURL,
          reusedExistingFile: false
        ),
        payload: StagedInstallerArtifact(
          artifact: payloadArtifact,
          fileURL: payloadURL,
          reusedExistingFile: false
        )
      )
      let catalogEnvelope = HelperCatalogEnvelope(
        catalogPayload: catalogPayload,
        catalogSignature: catalogSignature,
        expectedChannel: "stable",
        isSealedCatalog: false,
        installerVersion: "2.6.0",
        installerVersionPolicy: .failClosed
      )
      let authenticator = HelperCatalogAuthenticator(
        trustRoot: trustRoot,
        workingDirectory: helperWorkingDir,
        expectedOwner: geteuid(),
        helperInstallerVersion: InstallerVersion(major: 2, minor: 6, patch: 0),
        installerVersionPolicy: .failClosed,
        now: { [now] in now },
        liveGeometryObserver: FixedLoopbackGeometryObserver(geometry: liveGeometry)
      )
      return LoopbackFixture(
        root: root,
        helperWorkingDir: helperWorkingDir,
        appHandoffDir: appHandoffDir,
        privateKey: privateKey,
        authenticator: authenticator,
        assets: assets,
        candidateRequest: candidateRequest,
        approval: approval,
        catalogEnvelope: catalogEnvelope,
        executionTranscript: executionTranscript,
        restoreImage: restoreImageURL
      )
    }
  }

  private final class LoopbackXPCListenerDelegate: NSObject, NSXPCListenerDelegate,
    @unchecked Sendable
  {
    private let endpoint: ClosedEngineXPCServiceEndpoint

    init(endpoint: ClosedEngineXPCServiceEndpoint) {
      self.endpoint = endpoint
    }

    func listener(
      _ listener: NSXPCListener,
      shouldAcceptNewConnection newConnection: NSXPCConnection
    ) -> Bool {
      newConnection.remoteObjectInterface = NSXPCInterface(
        with: ClosedEngineTypedProgressClient.self
      )
      newConnection.exportedInterface = NSXPCInterface(with: ClosedEngineXPCService.self)
      newConnection.exportedObject = endpoint
      newConnection.activate()
      return true
    }
  }

  private final class RecordingTypedSink: TypedHelperProgressSink, @unchecked Sendable {
    private let lock = NSLock()
    private var storage = [TypedHelperProgressEvent]()

    var events: [TypedHelperProgressEvent] { lock.withLock { storage } }

    func didEmitTypedProgress(_ event: TypedHelperProgressEvent) {
      lock.withLock { storage.append(event) }
    }
  }

  private final class RecordingRawJournalSink: EngineJournalProgressSink, @unchecked Sendable {
    private let lock = NSLock()
    private var storage = [Data]()

    var chunks: [Data] { lock.withLock { storage } }
    var text: String {
      String(decoding: chunks.reduce(into: Data()) { $0.append($1) }, as: UTF8.self)
    }

    func journalDidAppend(_ completeLines: Data) {
      lock.withLock { storage.append(completeLines) }
    }
  }

  private actor ControllableJournalExecutor: ImportedEngineHandoffExecuting {
    private let transcript: Data
    private let pauseAfterLineCount: Int?
    private var paused = false
    private var pauseWaiters = [UUID: CheckedContinuation<Void, Never>]()
    private var resumed = false
    private var resumeWaiter: CheckedContinuation<Void, Never>?
    private var finished = false
    private var finishWaiters = [UUID: CheckedContinuation<Void, Never>]()
    private var _executeCallCount = 0

    var executeCallCount: Int { _executeCallCount }

    init(transcript: Data, pauseAfterLineCount: Int?) {
      self.transcript = transcript
      self.pauseAfterLineCount = pauseAfterLineCount
    }

    func waitUntilPaused(timeout: Duration) async -> Bool {
      if paused { return true }
      let waiterID = UUID()
      return await withTaskGroup(of: Bool.self) { group in
        group.addTask {
          await self.awaitPauseSignal(id: waiterID)
          return await self.isPaused
        }
        group.addTask {
          try? await Task.sleep(for: timeout)
          await self.cancelPauseWaiter(id: waiterID)
          return false
        }
        let result = await group.next() ?? false
        group.cancelAll()
        return result
      }
    }

    private var isPaused: Bool { paused }
    private var isFinished: Bool { finished }

    private func awaitPauseSignal(id: UUID) async {
      if paused { return }
      await withCheckedContinuation { continuation in
        pauseWaiters[id] = continuation
      }
    }

    private func cancelPauseWaiter(id: UUID) {
      pauseWaiters.removeValue(forKey: id)?.resume()
    }

    func resume() {
      resumed = true
      resumeWaiter?.resume()
      resumeWaiter = nil
    }

    func waitUntilFinished(timeout: Duration) async -> Bool {
      if finished { return true }
      let waiterID = UUID()
      return await withTaskGroup(of: Bool.self) { group in
        group.addTask {
          await self.awaitFinishSignal(id: waiterID)
          return await self.isFinished
        }
        group.addTask {
          try? await Task.sleep(for: timeout)
          await self.cancelFinishWaiter(id: waiterID)
          return false
        }
        let result = await group.next() ?? false
        group.cancelAll()
        return result
      }
    }

    private func awaitFinishSignal(id: UUID) async {
      if finished { return }
      await withCheckedContinuation { continuation in
        finishWaiters[id] = continuation
      }
    }

    private func cancelFinishWaiter(id: UUID) {
      finishWaiters.removeValue(forKey: id)?.resume()
    }

    func execute(
      _ package: ImportedEngineHandoffPackage,
      authorization: MachineOwnerAuthorization,
      operation: EngineHandoffOperation
    ) async throws -> Data {
      _executeCallCount += 1
      let workingDirectory = package.packageURL.deletingLastPathComponent()
      let journal = EngineJournalLocator.journalURL(
        workingDirectory: workingDirectory,
        bindingDigest: package.bindingDigest
      )!
      try FileManager.default.createDirectory(
        at: journal.deletingLastPathComponent(),
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
      FileManager.default.createFile(
        atPath: journal.path,
        contents: nil,
        attributes: [.posixPermissions: 0o600]
      )
      let handle = try FileHandle(forWritingTo: journal)
      defer {
        try? handle.close()
        finished = true
        for waiter in finishWaiters.values { waiter.resume() }
        finishWaiters.removeAll()
      }

      var lines = [Data]()
      var start = transcript.startIndex
      while let newline = transcript[start...].firstIndex(of: 0x0A) {
        lines.append(Data(transcript[start...newline]))
        start = transcript.index(after: newline)
      }

      for (index, line) in lines.enumerated() {
        try handle.write(contentsOf: line)
        try handle.synchronize()
        if let pauseCount = pauseAfterLineCount, index + 1 == pauseCount {
          paused = true
          for waiter in pauseWaiters.values { waiter.resume() }
          pauseWaiters.removeAll()
          if !resumed {
            await withCheckedContinuation { continuation in
              resumeWaiter = continuation
            }
          }
        }
      }
      return transcript
    }
  }

  private struct AcceptingTypedCredentialValidator: MachineOwnerCredentialValidating {
    func validate(_ authorization: MachineOwnerAuthorization) throws {}
  }

  private struct GrantedTypedAuthorization: EngineExecutionAuthorizing {
    func decision(for invocation: ClosedEngineInvocation) async -> EngineAuthorizationDecision {
      .granted
    }
  }

  private struct FixedLoopbackGeometryObserver: LiveGeometryObserving {
    let geometry: ObservedLiveGeometry
    func observeLiveGeometry(
      metadataURL: URL?,
      resolvedHardwareProfile: ResolvedBoardHardwareProfile?
    ) throws -> ObservedLiveGeometry { geometry }
    func observeLiveDeviceIdentity() throws -> ObservedLiveDeviceIdentity {
      ObservedLiveDeviceIdentity(
        deviceIdentifier: geometry.deviceIdentifier,
        systemStoreIdentifier: geometry.systemStoreIdentifier
      )
    }
  }
#endif
