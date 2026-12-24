// SPDX-License-Identifier: MIT
// Ported from aurora-silicon/aurora-installer RadioFirmwareRestoreImages.swift.
#if os(macOS)
  import CryptoKit
  import Foundation

  /// Verified sealed range recipe for extracting one Mac board's Broadcom Wi-Fi
  /// firmware from the stub restore image's System volume.
  public struct RadioFirmwareSource: Sendable {
    public static let wifiPath = "usr/share/firmware/wifi"

    public let build: String
    public let board: String
    public let recipeSHA256: String
    public let recipeData: Data
    public let sourceURL: URL
    public let sourceSizeBytes: UInt64
    public let sourceSHA256: String

    public init(
      build: String,
      board: String,
      recipeSHA256: String,
      recipeData: Data,
      sourceURL: URL,
      sourceSizeBytes: UInt64,
      sourceSHA256: String
    ) {
      self.build = build
      self.board = board
      self.recipeSHA256 = recipeSHA256
      self.recipeData = recipeData
      self.sourceURL = sourceURL
      self.sourceSizeBytes = sourceSizeBytes
      self.sourceSHA256 = sourceSHA256
    }
  }

  public enum RadioFirmwareRestoreImageError: Error, LocalizedError, Equatable, Sendable {
    case invalidIndex(String)
    case imageNotCovered(String)
    case boardMissingForMachine(build: String, machine: String)
    case boardMismatch(build: String, detected: String, expected: String)
    case recipeMissing(build: String, board: String)
    case recipeDigestMismatch(build: String, board: String)
    case invalidRecipe(String)

    public var errorDescription: String? {
      switch self {
      case .invalidIndex(let detail):
        return "Invalid radio firmware restore image index: \(detail)"
      case .imageNotCovered(let url):
        return "No Wi-Fi firmware recipe for restore image \(url)."
      case .boardMissingForMachine(let build, let machine):
        return "Restore image \(build) names no Wi-Fi board for \(machine)."
      case .boardMismatch(let build, let detected, let expected):
        return
          "This Mac's Wi-Fi board is \(detected), but restore image \(build) names \(expected)."
      case .recipeMissing(let build, let board):
        return "No Wi-Fi firmware recipe for board \(board) in \(build)."
      case .recipeDigestMismatch(let build, let board):
        return "Wi-Fi firmware recipe SHA-256 mismatch for \(build)-\(board)."
      case .invalidRecipe(let detail):
        return "Invalid Wi-Fi firmware recipe: \(detail)"
      }
    }
  }

  /// Resolves sealed IPSW System-volume Wi-Fi range recipes embedded via
  /// `OmarchyFirmwareRecipePlugin` (68 board recipes across `25G83` and
  /// `26B123`). `26B7124` and `26B8125` carry empty `boards`/`recipes` maps and
  /// fail closed when queried for a board.
  public enum RadioFirmwareRestoreImages {
    struct Image: Codable, Equatable, Sendable {
      enum CodingKeys: String, CodingKey {
        case build, url, boards, recipes, sha256
        case sizeBytes = "size_bytes"
      }

      let build: String
      let url: String
      let sizeBytes: UInt64
      let sha256: String
      /// BuildManifest `DeviceClass` (e.g. `j616sap`) to Wi-Fi board (`hostomel`).
      let boards: [String: String]
      /// Wi-Fi board to lowercase SHA-256 of its recipe JSON.
      let recipes: [String: String]
    }

    struct Index: Codable, Equatable, Sendable {
      let schema: Int
      let kind: String
      let images: [Image]
    }

    static func sha256Hex(_ data: Data) -> String {
      SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private static func isLowercaseSHA256(_ value: String) -> Bool {
      value.utf8.count == 64
        && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    static func decodeIndex(_ bytes: Data) throws -> Index {
      let index = try JSONDecoder().decode(Index.self, from: bytes)
      guard index.schema == 1,
        index.kind == "aurora-radio-firmware-restore-images",
        index.images.count <= 64
      else {
        throw RadioFirmwareRestoreImageError.invalidIndex("unexpected schema or kind")
      }
      var urls = Set<String>()
      for image in index.images {
        guard image.build.range(of: #"\A[0-9A-Za-z]{1,16}\z"#, options: .regularExpression) != nil,
          !urls.contains(image.url),
          let parsedURL = URL(string: image.url),
          CompiledHardwareCapabilityCeiling.isAllowedIPSWURL(parsedURL),
          image.sizeBytes > 0,
          isLowercaseSHA256(image.sha256),
          image.recipes.values.allSatisfy(isLowercaseSHA256),
          Set(image.boards.values) == Set(image.recipes.keys)
        else {
          throw RadioFirmwareRestoreImageError.invalidIndex(
            "invalid image entry \(image.build)"
          )
        }
        urls.insert(image.url)
      }
      return index
    }

    static func embeddedIndexData() throws -> Data {
      let bytes = EmbeddedRadioFirmwareRecipes.index
      guard sha256Hex(bytes) == EmbeddedRadioFirmwareRecipes.indexSHA256 else {
        throw RadioFirmwareRestoreImageError.invalidIndex("embedded index SHA-256 mismatch")
      }
      return bytes
    }

    /// True when `stubSource` is listed in the sealed radio-firmware index.
    public static func covers(stubSource: URL) throws -> Bool {
      try decodeIndex(embeddedIndexData()).images.contains {
        $0.url == stubSource.absoluteString
      }
    }

    /// True when `stubSource` is listed AND names a Wi-Fi board for `machine`
    /// (e.g. `"j616s"` or `"j616sap"`).
    public static func covers(stubSource: URL, machine: String) throws -> Bool {
      try covers(
        stubSource: stubSource,
        machine: machine,
        index: embeddedIndexData()
      )
    }

    static func covers(stubSource: URL, machine: String, index bytes: Data) throws -> Bool {
      guard
        let image = try decodeIndex(bytes).images.first(where: {
          $0.url == stubSource.absoluteString
        })
      else {
        return false
      }
      let deviceClass = normalizedDeviceClass(machine)
      return image.boards[deviceClass] != nil
    }

    /// Returns the verified embedded recipe for `machine` whose device tree
    /// names `board`, failing closed when a covered IPSW lacks that board or
    /// recipe.
    public static func source(
      stubSource: URL,
      machine: String,
      board: String
    ) throws -> RadioFirmwareSource {
      try source(
        stubSource: stubSource,
        machine: machine,
        board: board,
        index: embeddedIndexData(),
        recipes: EmbeddedRadioFirmwareRecipes.recipes
      )
    }

    static func source(
      stubSource: URL,
      machine: String,
      board: String,
      index bytes: Data,
      recipes: [String: Data]
    ) throws -> RadioFirmwareSource {
      let index = try decodeIndex(bytes)
      guard let image = index.images.first(where: { $0.url == stubSource.absoluteString }) else {
        throw RadioFirmwareRestoreImageError.imageNotCovered(stubSource.absoluteString)
      }
      let deviceClass = normalizedDeviceClass(machine)
      guard let expectedBoard = image.boards[deviceClass] else {
        throw RadioFirmwareRestoreImageError.boardMissingForMachine(
          build: image.build,
          machine: deviceClass
        )
      }
      guard expectedBoard == board else {
        throw RadioFirmwareRestoreImageError.boardMismatch(
          build: image.build,
          detected: board,
          expected: expectedBoard
        )
      }
      guard let expectedDigest = image.recipes[board],
        let recipeBytes = recipes["\(image.build)-\(board).json"]
      else {
        throw RadioFirmwareRestoreImageError.recipeMissing(build: image.build, board: board)
      }
      guard sha256Hex(recipeBytes) == expectedDigest else {
        throw RadioFirmwareRestoreImageError.recipeDigestMismatch(
          build: image.build,
          board: board
        )
      }
      try validateRecipeMatchesImage(recipeBytes, image: image)
      guard let url = URL(string: image.url) else {
        throw RadioFirmwareRestoreImageError.invalidIndex("bad image URL")
      }
      return RadioFirmwareSource(
        build: image.build,
        board: board,
        recipeSHA256: expectedDigest,
        recipeData: recipeBytes,
        sourceURL: url,
        sourceSizeBytes: image.sizeBytes,
        sourceSHA256: image.sha256
      )
    }

    static func validateRecipeMatchesImage(_ bytes: Data, image: Image) throws {
      guard let object = try JSONSerialization.jsonObject(with: bytes) as? [String: Any],
        let source = object["source"] as? [String: Any],
        let url = source["url"] as? String,
        let sizeNumber = source["size_bytes"] as? NSNumber,
        let sha = source["sha256"] as? String,
        let files = object["files"] as? [[String: Any]]
      else {
        throw RadioFirmwareRestoreImageError.invalidRecipe("missing source or files fields")
      }
      guard url == image.url,
        sizeNumber.uint64Value == image.sizeBytes,
        sha == image.sha256
      else {
        throw RadioFirmwareRestoreImageError.invalidRecipe(
          "source metadata does not match index entry \(image.build)"
        )
      }
      let wifiPrefix = RadioFirmwareSource.wifiPath + "/"
      for file in files {
        guard let name = file["name"] as? String,
          let sourcePath = file["source"] as? String,
          let transform = file["transform"] as? String,
          name == sourcePath,
          transform == "identity",
          name.hasPrefix(wifiPrefix)
        else {
          throw RadioFirmwareRestoreImageError.invalidRecipe(
            "recipe file entry is outside \(wifiPrefix) or not identity"
          )
        }
      }
    }

    private static func normalizedDeviceClass(_ machine: String) -> String {
      let lowered = machine.lowercased()
      return lowered.hasSuffix("ap") ? lowered : lowered + "ap"
    }
  }
#endif
