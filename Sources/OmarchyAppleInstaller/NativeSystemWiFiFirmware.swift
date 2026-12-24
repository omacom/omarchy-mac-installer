// SPDX-License-Identifier: MIT
// Ported from aurora-silicon/aurora-installer NativeSystemWiFiFirmware.swift.
#if os(macOS)
  import CryptoKit
  import Darwin
  import Foundation
  import IOKit

  /// Reads the Mac's Wi-Fi board (`wlan` `module-instance`) and extracts that
  /// board's Wi-Fi firmware strictly from the stub restore image's System
  /// volume via a sealed range recipe — never from running macOS
  /// `/usr/share/firmware/wifi`.
  public enum NativeSystemWiFiFirmware {
    public static let wifiRelativePrefix = RadioFirmwareSource.wifiPath

    /// Extracted Wi-Fi files for one board from a covered stub IPSW.
    public struct ExtractedBoardWiFi: Equatable, Sendable {
      public let build: String
      public let board: String
      public let files: [LiveCapturedFileSource]

      public var provenance: String { "ipsw:\(build)" }

      public init(build: String, board: String, files: [LiveCapturedFileSource]) {
        self.build = build
        self.board = board
        self.files = files
      }
    }

    /// Reads this Mac's Wi-Fi board name from the IODeviceTree `wlan` node's
    /// `module-instance` property (e.g. `"hostomel"`, `"mriya"`, `"texa"`).
    public static func board() throws -> String? {
      var iterator: io_iterator_t = 0
      guard
        IORegistryCreateIterator(
          kIOMainPortDefault,
          kIODeviceTreePlane,
          IOOptionBits(kIORegistryIterateRecursively),
          &iterator
        ) == KERN_SUCCESS
      else {
        return nil
      }
      defer { IOObjectRelease(iterator) }
      var count = 0
      while true {
        try Task.checkCancellation()
        let entry = IOIteratorNext(iterator)
        if entry == 0 { return nil }
        defer { IOObjectRelease(entry) }
        count += 1
        guard count <= 65_536 else { return nil }
        var name = [CChar](repeating: 0, count: 128)
        guard IORegistryEntryGetNameInPlane(entry, kIODeviceTreePlane, &name) == KERN_SUCCESS,
          String(decoding: name.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
            == "wlan",
          let bytes = IORegistryEntryCreateCFProperty(
            entry, "module-instance" as CFString, kCFAllocatorDefault, 0
          )?.takeRetainedValue() as? Data
        else {
          continue
        }
        return admittedBoardName(bytes)
      }
    }

    /// Accepts only short lowercase ASCII Apple board names.
    public static func admittedBoardName(_ bytes: Data) -> String? {
      let value = String(decoding: bytes.prefix { $0 != 0 }, as: UTF8.self)
      guard value.range(of: #"\A[a-z][a-z0-9]{0,31}\z"#, options: .regularExpression) != nil else {
        return nil
      }
      return value
    }

    /// Computes the exact set of allowlisted Wi-Fi subpaths (relative to
    /// `usr/share/firmware/wifi/`) declared in a sealed radio-firmware recipe.
    /// Excludes non-allowlisted metadata files (`.plist`, `.man`, `.pcfb`,
    /// `.cal`) that Apple ships alongside firmware binaries.
    public static func allowlistedRelativeSubpaths(inRecipeData recipeData: Data) throws -> Set<
      String
    > {
      guard let object = try JSONSerialization.jsonObject(with: recipeData) as? [String: Any],
        let files = object["files"] as? [[String: Any]]
      else {
        throw RadioFirmwareRestoreImageError.invalidRecipe("missing files array")
      }
      let prefix = wifiRelativePrefix + "/"
      var allowed = Set<String>()
      for entry in files {
        guard let name = entry["name"] as? String, name.hasPrefix(prefix) else {
          throw RadioFirmwareRestoreImageError.invalidRecipe("recipe entry outside \(prefix)")
        }
        let subpath = String(name.dropFirst(prefix.count))
        if FirmwareAcquisitionManifest.isAllowlistedWiFiRelativePath(
          "installed_system_wifi/\(subpath)"
        ) {
          allowed.insert(subpath)
        }
      }
      guard !allowed.isEmpty else {
        throw RadioFirmwareRestoreImageError.invalidRecipe(
          "recipe contains no allowlisted Wi-Fi firmware files"
        )
      }
      return allowed
    }

    /// Extracts ONLY `board`'s allowlisted Wi-Fi files from the covered stub
    /// IPSW System volume. Returns `nil` ONLY when `source` is not covered by
    /// the sealed radio-firmware index (legacy `13.5`/`14.8.3` stubs). Fails
    /// closed if a covered IPSW has no recipe for `machine`/`board`, yields an
    /// incomplete inventory, or fails allowlist validation.
    public static func extractBoardWiFi(
      source: URL,
      machine: String,
      board: String?,
      scratchParent: URL,
      decryptor: any StubImageDecrypting = InProcessRestoreImageDecryptor()
    ) async throws -> ExtractedBoardWiFi? {
      guard try RadioFirmwareRestoreImages.covers(stubSource: source) else {
        return nil
      }
      guard let board, !board.isEmpty else {
        throw RadioFirmwareRestoreImageError.boardMissingForMachine(
          build: source.lastPathComponent,
          machine: machine
        )
      }
      let radio = try RadioFirmwareRestoreImages.source(
        stubSource: source,
        machine: machine,
        board: board
      )
      let expectedSubpaths = try allowlistedRelativeSubpaths(inRecipeData: radio.recipeData)
      let workDir = scratchParent.appendingPathComponent(
        "wifi-recipe-\(radio.build)-\(radio.board)-\(UUID().uuidString.lowercased())",
        isDirectory: true
      )
      guard Darwin.mkdir(workDir.path, 0o700) == 0 else {
        throw NativeStage1LiveAdapterError.mountFailed(
          "unable to create Wi-Fi recipe staging dir (errno=\(errno))")
      }
      defer { try? FileManager.default.removeItem(at: workDir) }

      let recipeURL = workDir.appendingPathComponent(
        "\(radio.build)-\(radio.board).json", isDirectory: false)
      let fd = Darwin.open(
        recipeURL.path,
        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
        0o600
      )
      guard fd >= 0 else {
        throw NativeStage1LiveAdapterError.mountFailed(
          "unable to write Wi-Fi recipe (errno=\(errno))")
      }
      do {
        _ = fchmod(fd, 0o600)
        try PayloadZIPArchive.writeAll(fd: fd, data: radio.recipeData)
        _ = fsync(fd)
        Darwin.close(fd)
      } catch {
        Darwin.close(fd)
        throw error
      }

      let fetchedDir = workDir.appendingPathComponent("fetched", isDirectory: true)
      try await decryptor.extractFirmwareRanges(
        recipePath: recipeURL,
        expectedSHA256: radio.recipeSHA256,
        outputDirectory: fetchedDir
      )
      let wifiRoot = fetchedDir.appendingPathComponent(wifiRelativePrefix, isDirectory: true)
      let files = try LiveHostFirmwareInputReader.collectRegularFiles(
        under: wifiRoot,
        relativePrefix: nil,
        maxTotalBytes: FirmwareCaptureLimits.default.maxInstalledSystemWiFiBytes,
        optionalIfMissing: false,
        filter: { expectedSubpaths.contains($0) }
      )
      let collectedSubpaths = Set(files.map(\.relativePath))
      guard collectedSubpaths == expectedSubpaths else {
        let missing = expectedSubpaths.subtracting(collectedSubpaths).sorted()
        let extra = collectedSubpaths.subtracting(expectedSubpaths).sorted()
        throw RadioFirmwareRestoreImageError.invalidRecipe(
          "extracted Wi-Fi inventory mismatch for \(radio.build)-\(radio.board) "
            + "(missing: \(missing.count), extra: \(extra.count))"
        )
      }
      return ExtractedBoardWiFi(build: radio.build, board: radio.board, files: files)
    }

    /// M4 Pro / M4 Max laptops requiring complete BCM4388 rev C2 firmware.
    public static let m4ProMaxWiFi: [String: (chip: String, board: String)] = [
      "j614s": ("4388c2", "mriya"),
      "j614c": ("4388c2", "mriya"),
      "j616s": ("4388c2", "hostomel"),
      "j616c": ("4388c2", "hostomel"),
    ]

    /// Antenna SKUs that `brcmfmac` probes before falling back to `<board>`.
    public static let antennaSKUs = ["ID", "X0", "X2", "X3"]

    /// Returns missing required Wi-Fi output paths for `chip` and `board`,
    /// delegating to `SwiftWiFiFirmwareParser.missingWiFi` so vendor-qualified
    /// NVRAM names (e.g. `hostomel-WLMT-a.txt`, `hostomel-WLMT-u.txt`) match
    /// the established firmware contract.
    public static func missingWiFiOutputs(
      _ outputPaths: Set<String>,
      chip: String,
      board: String
    ) -> [String] {
      let outputs = Dictionary(uniqueKeysWithValues: outputPaths.map { ($0, Data([1])) })
      return SwiftWiFiFirmwareParser.missingWiFi(outputs: outputs, chip: chip, board: board)
    }
  }
#endif
