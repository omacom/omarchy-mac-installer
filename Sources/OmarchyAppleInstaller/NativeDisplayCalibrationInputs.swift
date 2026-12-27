// SPDX-License-Identifier: MIT
// Ported from aurora-silicon/aurora-installer NativeDisplayCalibrationInputs.swift.
#if os(macOS)
  import Darwin
  import Foundation

  /// Per-model display calibration tables (`System/Library/Display/<Model>/`)
  /// from the stub's restore image, `Ap,DisplayVendorCalibration` from the
  /// stub's restore directory, and per-panel `ADCL-*`/`dCfg-*` factory records.
  public enum NativeDisplayCalibrationInputs {
    public static let maximumFiles = 128
    public static let maximumTotalBytes = 64 << 20

    public struct PreparedDisplayCalibration: Equatable, Sendable {
      public let build: String?
      public let files: [LiveCapturedFileSource]
      public let skippedReason: String?

      public var provenance: String? { build.map { "ipsw:\($0)" } }

      public init(build: String?, files: [LiveCapturedFileSource], skippedReason: String?) {
        self.build = build
        self.files = files
        self.skippedReason = skippedReason
      }
    }

    public static func isAllowedFileName(_ name: String) -> Bool {
      guard !name.isEmpty,
        name != "dven.bin",
        !name.hasSuffix(".im4p"),
        !name.hasPrefix("."),
        name.utf8.allSatisfy({ $0 >= 0x21 && $0 < 0x7F }),
        !name.contains("/"),
        !name.contains("\\")
      else {
        return false
      }
      return name.range(
        of: #"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z"#, options: .regularExpression) != nil
    }

    /// Non-blocking extraction from the stub restore image's System volume.
    /// Returns empty with `skippedReason: nil` when uncovered (e.g. headless Macs).
    /// Rethrows genuine `CancellationError`; converts any other failure to `skippedReason`.
    public static func prepareLive(
      stubSource: URL,
      machine: String,
      scratchParent: URL,
      decryptor: any StubImageDecrypting = InProcessRestoreImageDecryptor()
    ) async throws -> PreparedDisplayCalibration {
      do {
        guard try DisplayCalibrationRestoreImages.covers(stubSource: stubSource, machine: machine)
        else {
          return PreparedDisplayCalibration(build: nil, files: [], skippedReason: nil)
        }
        let source = try DisplayCalibrationRestoreImages.source(
          stubSource: stubSource, machine: machine)
        let workDir = scratchParent.appendingPathComponent(
          "display-cal-\(source.build)-\(source.target)-\(UUID().uuidString.lowercased())",
          isDirectory: true
        )
        guard Darwin.mkdir(workDir.path, 0o700) == 0 else {
          throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        defer { try? FileManager.default.removeItem(at: workDir) }

        let recipeURL = workDir.appendingPathComponent(
          "\(source.build)-\(source.target).json",
          isDirectory: false
        )
        try wave2WritePrivateFile(at: recipeURL, data: source.recipeData)

        let fetchedDir = workDir.appendingPathComponent("fetched", isDirectory: true)
        try await decryptor.extractFirmwareRanges(
          recipePath: recipeURL,
          expectedSHA256: source.recipeSHA256,
          outputDirectory: fetchedDir
        )

        var captured = [LiveCapturedFileSource]()
        var seenNames = Set<String>()
        var totalBytes = 0
        for relPath in source.outputPaths {
          let baseName = String(relPath.split(separator: "/").last ?? "")
          guard isAllowedFileName(baseName), seenNames.insert(baseName).inserted else {
            throw Wave2FirmwareError("Disallowed display calibration file name: \(baseName)")
          }
          let data = try wave2ReadConfinedFile(
            root: fetchedDir,
            relativePath: relPath,
            maximumBytes: min(
              DisplayCalibrationFirmware.maximumRecordBytes, maximumTotalBytes - totalBytes)
          )
          guard data.count >= 12, data.prefix(4) == DisplayCalibrationFirmware.lcdaMagic else {
            throw Wave2FirmwareError("Display calibration table \(baseName) lacks LCDA header.")
          }
          totalBytes += data.count
          captured.append(LiveCapturedFileSource(relativePath: baseName, data: data))
        }
        guard !captured.isEmpty, captured.count <= maximumFiles else {
          throw Wave2FirmwareError("Empty or oversized display calibration set.")
        }
        return PreparedDisplayCalibration(build: source.build, files: captured, skippedReason: nil)
      } catch is CancellationError {
        throw CancellationError()
      } catch {
        return PreparedDisplayCalibration(
          build: nil,
          files: [],
          skippedReason: String(describing: error)
        )
      }
    }
  }
#endif
