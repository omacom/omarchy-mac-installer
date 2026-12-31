#if os(macOS)
  import Foundation
  import OmarchyAppleInstallerTrustCore

  protocol TryExportReader: Sendable {
    func discover() -> Result<TryOmarchyExportDiscoveryResult, TryOmarchyExportProblem>
    func verify(_ export: TryOmarchyExport, isCancelled: () -> Bool) throws -> TryOmarchyExport
    func openForStaging(_ export: TryOmarchyExport) throws -> (bundle: FileHandle, receipt: Data)
  }

  extension TryOmarchyExportDiscovery: TryExportReader {}

  /// Start requests and apply their results on the session's actor, in the
  /// same order as the page. Only the file reads run on background queues.
  @MainActor
  public final class TryOmarchyExportShelf {
    private var exports: [String: TryOmarchyExport] = [:]
    private var search = 0
    private var verification: Progress?
    private let reader: any TryExportReader

    nonisolated init(reader: any TryExportReader) {
      self.reader = reader
    }

    public nonisolated convenience init(discovery: TryOmarchyExportDiscovery) {
      self.init(reader: discovery)
    }

    /// Try Omarchy's Exports folder in this user's home.
    public nonisolated static func home() -> TryOmarchyExportShelf {
      TryOmarchyExportShelf(
        discovery: TryOmarchyExportDiscovery(
          directory: TryOmarchyExportDiscovery.exportsDirectory(
            home: FileManager.default.homeDirectoryForCurrentUser
          )
        )
      )
    }

    public func look() async -> TryOmarchyExportsDisplay {
      search += 1
      let request = search
      let result = await Self.offCooperativePool { [reader] in reader.discover() }
      guard request == search else { return .notChecked }
      switch result {
      case .success(let found):
        exports = Dictionary(
          uniqueKeysWithValues: found.exports.map {
            ($0.receipt.exportID, $0.keepingVerification(of: exports[$0.receipt.exportID]))
          }
        )
        return .found(
          found.exports.map(TryOmarchyExportDisplay.init),
          unusable: found.rejected.count
        )
      case .failure:
        exports = [:]
        return .unavailable
      }
    }

    /// Hashes the export the latest look saw; a replaced or changed file fails.
    public func verify(id: String) async -> TryOmarchyExportCheck {
      cancelVerification()
      guard let export = exports[id] else { return .failed(PlainLanguage.tryExportMissing) }
      let check = Progress(totalUnitCount: 1)
      verification = check
      let result = await Self.offCooperativePool { [reader] in
        Result { try reader.verify(export) { check.isCancelled } }
      }
      guard verification === check else { return .failed(PlainLanguage.tryExportMissing) }
      verification = nil
      switch result {
      case .success(let verified):
        guard let current = exports[id], current.revision == export.revision,
          current.publishedAt == export.publishedAt
        else { return .failed(PlainLanguage.tryExportFailure(.changedDuringVerification)) }
        exports[id] = verified
        return .verified
      case .failure(let problem as TryOmarchyExportProblem):
        return .failed(PlainLanguage.tryExportFailure(problem))
      case .failure:
        return .failed(PlainLanguage.tryExportMissing)
      }
    }

    /// The checked export's receipt and open bundle, unless either changed.
    public nonisolated func openForStaging(_ export: TryOmarchyExport) throws -> (
      bundle: FileHandle, receipt: Data
    ) {
      try reader.openForStaging(export)
    }

    /// The export with this id, once a check passed.
    public func verifiedExport(id: String) -> TryOmarchyExport? {
      exports[id].flatMap { $0.verified ? $0 : nil }
    }

    /// Stops the check under way, if any; its answer is no longer wanted.
    public func cancelVerification() {
      verification?.cancel()
      verification = nil
    }

    /// File reads and hashing can take a while; keep them off the shared pool.
    private static func offCooperativePool<T: Sendable>(
      _ work: @escaping @Sendable () -> T
    ) async -> T {
      await withCheckedContinuation { continuation in
        DispatchQueue.global(qos: .userInitiated).async {
          continuation.resume(returning: work())
        }
      }
    }
  }
#endif
