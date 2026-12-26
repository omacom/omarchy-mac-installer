// SPDX-License-Identifier: MIT
// Ported from aurora-silicon/aurora-installer NativeISPANEInputs.swift.
#if os(macOS)
  import Darwin
  import Foundation

  /// Camera ANE networks (`ispane.afpp`) from the System volume of the stub's
  /// restore image, never from the running macOS.
  public enum NativeISPANEInputs {
    public static let maximumBytes = 64 << 20

    public struct PreparedISPANE: Equatable, Sendable {
      public let build: String?
      public let file: LiveCapturedFileSource?
      public let skippedReason: String?

      public var provenance: String? { build.map { "ipsw:\($0)" } }

      public init(build: String?, file: LiveCapturedFileSource?, skippedReason: String?) {
        self.build = build
        self.file = file
        self.skippedReason = skippedReason
      }
    }

    /// Non-blocking extraction of `ispane.afpp` from the stub restore image's
    /// System volume. Returns empty with `skippedReason: nil` when uncovered.
    /// Rethrows genuine `CancellationError`; converts other failures to `skippedReason`.
    public static func prepareLive(
      stubSource: URL,
      machine: String,
      scratchParent: URL,
      decryptor: any StubImageDecrypting = InProcessRestoreImageDecryptor()
    ) async throws -> PreparedISPANE {
      do {
        guard try ISPANERestoreImages.covers(stubSource: stubSource, machine: machine) else {
          return PreparedISPANE(build: nil, file: nil, skippedReason: nil)
        }
        let source = try ISPANERestoreImages.source(stubSource: stubSource, machine: machine)
        let workDir = scratchParent.appendingPathComponent(
          "isp-ane-\(source.build)-\(source.board)-\(UUID().uuidString.lowercased())",
          isDirectory: true
        )
        guard Darwin.mkdir(workDir.path, 0o700) == 0 else {
          throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        defer { try? FileManager.default.removeItem(at: workDir) }

        let recipeURL = workDir.appendingPathComponent(
          "\(source.build)-\(source.board).json",
          isDirectory: false
        )
        try wave2WritePrivateFile(at: recipeURL, data: source.recipeData)

        let fetchedDir = workDir.appendingPathComponent("fetched", isDirectory: true)
        try await decryptor.extractFirmwareRanges(
          recipePath: recipeURL,
          expectedSHA256: source.recipeSHA256,
          outputDirectory: fetchedDir
        )

        let data = try wave2ReadConfinedFile(
          root: fetchedDir,
          relativePath: source.sourcePath,
          maximumBytes: maximumBytes
        )
        return PreparedISPANE(
          build: source.build,
          file: LiveCapturedFileSource(relativePath: ISPANESource.fileName, data: data),
          skippedReason: nil
        )
      } catch is CancellationError {
        throw CancellationError()
      } catch {
        return PreparedISPANE(
          build: nil,
          file: nil,
          skippedReason: String(describing: error)
        )
      }
    }
  }
#endif
