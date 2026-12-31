#if os(macOS)
  import Foundation
  import Synchronization
  import Testing

  @testable import OmarchyAppleInstallerTrustCore
  @testable import OmarchyInstallerUXCore

  @MainActor
  struct TryOmarchyExportShelfTests {
    /// Hold a background read after it has taken its snapshot.
    private final class Reader: TryExportReader {
      typealias Answer = Result<TryOmarchyExportDiscoveryResult, TryOmarchyExportProblem>
      let answer: Mutex<Answer>
      let paused = AsyncStream.makeStream(of: Void.self)
      let resume = DispatchSemaphore(value: 0)
      let pauseNextLook = Mutex(false)

      init(_ answer: Answer) { self.answer = Mutex(answer) }

      func pause() {
        paused.continuation.yield()
        if resume.wait(timeout: .now() + 5) == .timedOut { Issue.record("Read timed out") }
      }

      func discover() -> Answer {
        let snapshot = answer.withLock { $0 }
        if pauseNextLook.withLock({ value in
          defer { value = false }
          return value
        }) {
          pause()
        }
        return snapshot
      }

      func verify(_ export: TryOmarchyExport, isCancelled: () -> Bool) throws -> TryOmarchyExport {
        pause()
        if isCancelled() { throw CancellationError() }
        return export
      }

      func openForStaging(_ export: TryOmarchyExport) throws -> (bundle: FileHandle, receipt: Data)
      {
        throw TryOmarchyExportProblem.changedDuringVerification
      }
    }

    private func found(inode: UInt64 = 1, request: String = "first") -> Reader.Answer {
      var status = stat()
      status.st_ino = inode
      let receipt = TryOmarchyExportReceipt(
        requestID: request, exportID: "export", policyRevision: "1", bundleBytes: 123,
        bundleDigest: SHA256Digest(hashing: Data()), expandedBytes: 456, entries: 7)
      let export = TryOmarchyExport(
        directory: URL(fileURLWithPath: "/export"), receipt: receipt,
        publishedAt: Date(timeIntervalSince1970: 100), verified: false,
        bundleIdentity: TryOmarchyExportFileIdentity(status))
      return .success(TryOmarchyExportDiscoveryResult(exports: [export], rejected: [:]))
    }

    @Test func lateSearchCannotClearOrReplaceTheCache() async {
      for stale in [Reader.Answer.failure(.exportsFolderUnsafe), .success(.empty)] {
        let reader = Reader(stale)
        let shelf = TryOmarchyExportShelf(reader: reader)
        reader.pauseNextLook.withLock { $0 = true }
        let old = Task { await shelf.look() }
        var events = reader.paused.stream.makeAsyncIterator()
        await events.next()
        let current = found()
        reader.answer.withLock { $0 = current }
        let latest = await shelf.look()
        reader.resume.signal()
        _ = await old.value
        reader.resume.signal()
        #expect(latest.exports.first?.id == "export")
        #expect(await shelf.verify(id: "export") == .verified)
      }
    }

    @Test func refreshDuringHashingChecksTheBundleAndReceiptEvenWhenTheSummaryMatches() async {
      for replacement in [found(inode: 2), found(request: "second")] {
        let reader = Reader(found())
        let shelf = TryOmarchyExportShelf(reader: reader)
        let before = await shelf.look()
        let check = Task { await shelf.verify(id: "export") }
        var events = reader.paused.stream.makeAsyncIterator()
        await events.next()
        reader.answer.withLock { $0 = replacement }
        let after = await shelf.look()
        reader.resume.signal()
        #expect(before != after)
        #expect(
          await check.value == .failed(PlainLanguage.tryExportFailure(.changedDuringVerification)))
      }
    }
  }
#endif
