#if os(macOS)
  import Darwin
  import Foundation
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  final class EngineJournalTailTests: XCTestCase {
    func testLocatorMirrorsExecutorJournalPath() {
      let workingDirectory = URL(
        fileURLWithPath: InstallerProductIdentity.helperWorkingDirectory,
        isDirectory: true
      )
      let hex = String(repeating: "a", count: 64)

      let url = EngineJournalLocator.journalURL(
        workingDirectory: workingDirectory,
        bindingDigest: "sha256:" + hex
      )

      XCTAssertEqual(
        url?.path,
        "\(InstallerProductIdentity.helperWorkingDirectory)/execution-journals/\(hex).jsonl"
      )
    }

    func testLocatorRejectsMalformedDigest() {
      let workingDirectory = URL(fileURLWithPath: "/tmp", isDirectory: true)

      XCTAssertNil(
        EngineJournalLocator.journalURL(
          workingDirectory: workingDirectory,
          bindingDigest: "sha256:not-a-digest"
        )
      )
      XCTAssertNil(
        EngineJournalLocator.journalURL(
          workingDirectory: workingDirectory,
          bindingDigest: "../../etc/passwd"
        )
      )
    }

    func testTailerForwardsOnlyCompleteLinesAndBuffersPartialTail() async throws {
      let journal = temporaryJournalURL()
      defer { try? FileManager.default.removeItem(at: journal) }
      let sink = RecordingJournalSink()
      let tailer = EngineJournalTailer(
        journalURL: journal,
        expectedOwner: geteuid(),
        pollInterval: .milliseconds(20),
        sink: sink
      )

      // Tolerates a journal that does not exist yet.
      await tailer.start()
      try write("first\n", to: journal, append: false)
      try await waitForChunkCount(1, in: sink)
      try write("second\npart", to: journal, append: true)
      try await waitForChunkCount(2, in: sink)
      await tailer.stop()

      XCTAssertEqual(sink.text, "first\nsecond\n")
      XCTAssertFalse(sink.text.contains("part"))
    }

    func testStopPerformsFinalDrain() async throws {
      let journal = temporaryJournalURL()
      defer { try? FileManager.default.removeItem(at: journal) }
      let sink = RecordingJournalSink()
      let tailer = EngineJournalTailer(
        journalURL: journal,
        expectedOwner: geteuid(),
        pollInterval: .seconds(30),
        sink: sink
      )

      await tailer.start()
      try write("only-line\n", to: journal, append: false)
      await tailer.stop()

      XCTAssertEqual(sink.text, "only-line\n")
    }

    func testForeignOwnerStopsForwarding() async throws {
      let journal = temporaryJournalURL()
      defer { try? FileManager.default.removeItem(at: journal) }
      try write("line\n", to: journal, append: false)
      let sink = RecordingJournalSink()
      let tailer = EngineJournalTailer(
        journalURL: journal,
        expectedOwner: geteuid() &+ 1,
        pollInterval: .milliseconds(20),
        sink: sink
      )

      await tailer.start()
      try await Task.sleep(for: .milliseconds(60))
      await tailer.stop()

      XCTAssertEqual(sink.chunks.count, 0)
    }

    func testGroupReadableJournalStopsForwarding() async throws {
      let journal = temporaryJournalURL()
      defer { try? FileManager.default.removeItem(at: journal) }
      try write("line\n", to: journal, append: false)
      try FileManager.default.setAttributes(
        [.posixPermissions: 0o644],
        ofItemAtPath: journal.path
      )
      let sink = RecordingJournalSink()
      let tailer = EngineJournalTailer(
        journalURL: journal,
        expectedOwner: geteuid(),
        pollInterval: .milliseconds(20),
        sink: sink
      )

      await tailer.start()
      try await Task.sleep(for: .milliseconds(60))
      await tailer.stop()

      XCTAssertEqual(sink.chunks.count, 0)
    }

    func testChunkCapSplitsOnLineBoundaries() async throws {
      let journal = temporaryJournalURL()
      defer { try? FileManager.default.removeItem(at: journal) }
      let sink = RecordingJournalSink()
      let tailer = EngineJournalTailer(
        journalURL: journal,
        expectedOwner: geteuid(),
        pollInterval: .seconds(30),
        maximumChunkBytes: 8,
        sink: sink
      )

      await tailer.start()
      try write("aaa\nbbb\nccc\n", to: journal, append: false)
      await tailer.stop()

      XCTAssertEqual(sink.text, "aaa\nbbb\nccc\n")
      XCTAssertTrue(sink.chunks.count > 1)
      for chunk in sink.chunks {
        XCTAssertEqual(chunk.last, 0x0A)
      }
    }

    func testOversizedSingleLineIsForwardedAlone() async throws {
      let journal = temporaryJournalURL()
      defer { try? FileManager.default.removeItem(at: journal) }
      let sink = RecordingJournalSink()
      let tailer = EngineJournalTailer(
        journalURL: journal,
        expectedOwner: geteuid(),
        pollInterval: .seconds(30),
        maximumChunkBytes: 4,
        sink: sink
      )

      await tailer.start()
      try write("aaaaaaaaaa\nbb\n", to: journal, append: false)
      await tailer.stop()

      XCTAssertEqual(sink.chunks.first.map { String(decoding: $0, as: UTF8.self) }, "aaaaaaaaaa\n")
      XCTAssertEqual(sink.text, "aaaaaaaaaa\nbb\n")
    }

    func testAtomicFourToThreeLineRollbackReplaysFromOffsetZero() async throws {
      let journal = temporaryJournalURL()
      defer { try? FileManager.default.removeItem(at: journal) }
      let sink = RecordingJournalSink()
      let tailer = EngineJournalTailer(
        journalURL: journal,
        expectedOwner: geteuid(),
        pollInterval: .milliseconds(20),
        sink: sink
      )

      await tailer.start()
      try write("line1\nline2\nline3\nline4-uncommitted\n", to: journal, append: false)
      try await waitForChunkCount(1, in: sink)
      XCTAssertEqual(sink.chunks.count, 1)
      XCTAssertEqual(
        String(decoding: sink.chunks[0], as: UTF8.self),
        "line1\nline2\nline3\nline4-uncommitted\n"
      )

      // Atomic os.replace publishing a smaller 3-line rollback journal (new inode + shorter size).
      try write("line1\nline2\nline3\n", to: journal, append: false)
      try await waitForChunkCount(2, in: sink)
      await tailer.stop()

      XCTAssertEqual(sink.chunks.count, 2)
      XCTAssertEqual(String(decoding: sink.chunks[1], as: UTF8.self), "line1\nline2\nline3\n")
    }

    func testInPlaceTruncationReplaysFromOffsetZero() async throws {
      let journal = temporaryJournalURL()
      defer { try? FileManager.default.removeItem(at: journal) }
      let sink = RecordingJournalSink()
      let tailer = EngineJournalTailer(
        journalURL: journal,
        expectedOwner: geteuid(),
        pollInterval: .milliseconds(20),
        sink: sink
      )

      await tailer.start()
      try write("line1\nline2\nline3\nline4\n", to: journal, append: false)
      try await waitForChunkCount(1, in: sink)
      XCTAssertEqual(sink.chunks.count, 1)

      // Truncate in place (same inode, smaller size).
      let handle = try FileHandle(forWritingTo: journal)
      try handle.truncate(atOffset: 0)
      try handle.write(contentsOf: Data("line1\nline2\n".utf8))
      try handle.close()
      try await waitForChunkCount(2, in: sink)
      await tailer.stop()

      XCTAssertEqual(sink.chunks.count, 2)
      XCTAssertEqual(String(decoding: sink.chunks[1], as: UTF8.self), "line1\nline2\n")
    }

    func testInPlaceEqualSizeOverwriteWithUpdatedMtimeReplaysFromOffsetZero() async throws {
      let journal = temporaryJournalURL()
      defer { try? FileManager.default.removeItem(at: journal) }
      let sink = RecordingJournalSink()
      let tailer = EngineJournalTailer(
        journalURL: journal,
        expectedOwner: geteuid(),
        pollInterval: .milliseconds(20),
        sink: sink
      )

      await tailer.start()
      try write("line1\nline2\n", to: journal, append: false)
      try await waitForChunkCount(1, in: sink)
      XCTAssertEqual(sink.chunks.count, 1)
      XCTAssertEqual(String(decoding: sink.chunks[0], as: UTF8.self), "line1\nline2\n")

      // Touching mtime without changing bytes must not spuriously replay.
      let bumpedDate = Date().addingTimeInterval(2)
      try FileManager.default.setAttributes(
        [.modificationDate: bumpedDate],
        ofItemAtPath: journal.path
      )
      try await Task.sleep(for: .milliseconds(120))
      XCTAssertEqual(sink.chunks.count, 1)

      // Overwrite in place on the same inode with the exact same byte length
      // and a new modification timestamp.
      let handle = try FileHandle(forWritingTo: journal)
      try handle.seek(toOffset: 0)
      try handle.write(contentsOf: Data("line1\nlineX\n".utf8))
      try handle.close()
      try FileManager.default.setAttributes(
        [.modificationDate: bumpedDate.addingTimeInterval(2)],
        ofItemAtPath: journal.path
      )
      try await waitForChunkCount(2, in: sink)
      await tailer.stop()

      XCTAssertEqual(sink.chunks.count, 2)
      XCTAssertEqual(String(decoding: sink.chunks[1], as: UTF8.self), "line1\nlineX\n")
    }

    func testInPlaceRewriteWithGrowthAndTruncateToZeroReplayFromOffsetZero() async throws {
      // 1. In-place same-inode rewrite to a LARGER size with altered prefix replays from 0.
      do {
        let journal = temporaryJournalURL()
        defer { try? FileManager.default.removeItem(at: journal) }
        let sink = RecordingJournalSink()
        let tailer = EngineJournalTailer(
          journalURL: journal,
          expectedOwner: geteuid(),
          pollInterval: .milliseconds(20),
          sink: sink
        )

        await tailer.start()
        try write("line1\nline2\n", to: journal, append: false)
        try await waitForChunkCount(1, in: sink)
        XCTAssertEqual(sink.chunks.count, 1)

        let handle = try FileHandle(forWritingTo: journal)
        try handle.seek(toOffset: 0)
        try handle.write(contentsOf: Data("lineA\nlineB\nlineC\n".utf8))
        try handle.close()
        try FileManager.default.setAttributes(
          [.modificationDate: Date().addingTimeInterval(2)],
          ofItemAtPath: journal.path
        )
        try await waitForChunkCount(2, in: sink)
        await tailer.stop()

        XCTAssertEqual(sink.chunks.count, 2)
        XCTAssertEqual(String(decoding: sink.chunks[1], as: UTF8.self), "lineA\nlineB\nlineC\n")
      }

      // 2. Truncate-to-0 followed by fresh lines replays from offset 0.
      do {
        let journal = temporaryJournalURL()
        defer { try? FileManager.default.removeItem(at: journal) }
        let sink = RecordingJournalSink()
        let tailer = EngineJournalTailer(
          journalURL: journal,
          expectedOwner: geteuid(),
          pollInterval: .milliseconds(20),
          sink: sink
        )

        await tailer.start()
        try write("first\nsecond\n", to: journal, append: false)
        try await waitForChunkCount(1, in: sink)
        XCTAssertEqual(sink.chunks.count, 1)

        let truncateHandle = try FileHandle(forWritingTo: journal)
        try truncateHandle.truncate(atOffset: 0)
        try truncateHandle.close()
        try await Task.sleep(for: .milliseconds(120))
        XCTAssertEqual(sink.chunks.count, 1)

        let rewriteHandle = try FileHandle(forWritingTo: journal)
        try rewriteHandle.seek(toOffset: 0)
        try rewriteHandle.write(contentsOf: Data("fresh1\nfresh2\n".utf8))
        try rewriteHandle.close()
        try FileManager.default.setAttributes(
          [.modificationDate: Date().addingTimeInterval(2)],
          ofItemAtPath: journal.path
        )
        try await waitForChunkCount(2, in: sink)
        await tailer.stop()

        XCTAssertEqual(sink.chunks.count, 2)
        XCTAssertEqual(String(decoding: sink.chunks[1], as: UTF8.self), "fresh1\nfresh2\n")
      }
    }

    private func waitForChunkCount(
      _ expected: Int,
      in sink: RecordingJournalSink,
      timeout: Duration = .seconds(2)
    ) async throws {
      let clock = ContinuousClock()
      let deadline = clock.now.advanced(by: timeout)
      while sink.chunks.count < expected, clock.now < deadline {
        try await Task.sleep(for: .milliseconds(10))
      }
    }

    private func temporaryJournalURL() -> URL {
      FileManager.default.temporaryDirectory.appendingPathComponent(
        "omarchy-journal-\(UUID().uuidString.lowercased()).jsonl"
      )
    }

    private func write(
      _ text: String,
      to url: URL,
      append: Bool
    ) throws {
      if append, FileManager.default.fileExists(atPath: url.path) {
        let handle = try FileHandle(forWritingTo: url)
        defer { try? handle.close() }
        try handle.seekToEnd()
        try handle.write(contentsOf: Data(text.utf8))
        return
      }
      // The tailer disables itself for good if it ever sees the journal
      // readable by others, and it polls while a test writes. So the file
      // reaches its path already 0600: written and restricted under a
      // temporary name, then renamed into place.
      let staging = url.appendingPathExtension("staging")
      try Data(text.utf8).write(to: staging)
      try FileManager.default.setAttributes(
        [.posixPermissions: 0o600],
        ofItemAtPath: staging.path
      )
      guard Darwin.rename(staging.path, url.path) == 0 else {
        throw CocoaError(.fileWriteUnknown)
      }
    }
  }

  final class RecordingJournalSink: EngineJournalProgressSink, @unchecked Sendable {
    private let lock = NSLock()
    private var storage = [Data]()

    var chunks: [Data] {
      lock.withLock { storage }
    }

    var text: String {
      String(decoding: chunks.reduce(into: Data()) { $0.append($1) }, as: UTF8.self)
    }

    func journalDidAppend(_ completeLines: Data) {
      lock.withLock { storage.append(completeLines) }
    }
  }
#endif
